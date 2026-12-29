#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Seal a completed default101 close_range campaign and saved replay."""
from __future__ import annotations
import argparse,hashlib,io,json,sys,tarfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_production_close_range_v1 as reader
sha=reader.sha

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))

def write_json(path,value):
    path.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')

def package(campaign,replay,output):
    campaign,replay,output=(Path(p).resolve() for p in (campaign,replay,output))
    assert output.parent==ROOT/'validation' and output.name.startswith('disk-init-production-close-range-v1-')
    report=json.loads((campaign/'report.json').read_bytes())
    saved=json.loads((replay/'report.json').read_bytes())
    assert report['schema']==reader.SCHEMA and report['status']=='PASS' and report['boots']==8
    assert report['native_object_count']==101 and report['development_filtered'] is False
    assert (report['actual_syscalls'],report['range_calls'],report['execve_enosys_returns'])==(328,56,16)
    assert saved['schema']==reader.SCHEMA+'.saved-replay' and saved['status']=='PASS'
    assert saved['source_report']==identity(campaign/'report.json')
    assert saved['controls_detected']==['false-default-exec-adoption','return-rax','return-r15']
    assert len(saved['results'])==8 and all(row['status']=='PASS' for row in saved['results'])
    assert saved['full_original_runtime_verifier_used'] is saved['complete_saved_memory_replayed'] is True
    reader.verify_identities(report)
    output.mkdir(parents=True,exist_ok=False)
    files={}
    for prefix,root in [('campaign',campaign),('saved-replay',replay)]:
        for path in sorted(root.rglob('*')):
            assert not path.is_symlink(),path
            if not path.is_file():continue
            name=prefix+'/'+path.relative_to(root).as_posix();row=identity(path)
            assert name not in files
            files[name]=row
    archive=output/'production-close-range-v1.tar.xz'
    with tarfile.open(archive,'w:xz',preset=6) as tar:
        for name,row in files.items():
            raw=Path(row['path']).read_bytes()
            assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
            item=tarfile.TarInfo(name);item.size=len(raw);item.mode=0o644;item.mtime=0
            item.uid=item.gid=0;item.uname=item.gname=''
            tar.addfile(item,io.BytesIO(raw))
    observed={}
    with tarfile.open(archive,'r:xz') as tar:
        for item in tar:
            assert item.isfile() and item.name in files and item.name not in observed
            raw=tar.extractfile(item).read()
            expected=files[item.name]
            assert len(raw)==item.size==expected['bytes'] and sha(raw)==expected['sha256']
            observed[item.name]=dict(bytes=len(raw),sha256=sha(raw))
    assert set(observed)==set(files)
    (output/'report.json').write_bytes((campaign/'report.json').read_bytes())
    (output/'saved-replay.json').write_bytes((replay/'report.json').read_bytes())
    manifest=dict(schema=reader.SCHEMA+'.capsule-manifest',archive=identity(archive),
        members=len(files),uncompressed_bytes=sum(row['bytes'] for row in files.values()),files=observed,
        recorded_source_roots=dict(campaign=str(campaign),saved_replay=str(replay)),
        original_paths_preserved_in_reports=True,external_runtime_and_tools_not_bundled=True)
    write_json(output/'manifest.json',manifest)
    sources={name:identity(ROOT/name) for name in (
        'tests/disk_init_production_close_range_v1_support.py',
        'tests/test_disk_init_production_close_range_v1.py',
        'tools/package_disk_init_production_close_range_v1.py',
        'docs/disk-init-production-close-range-v1.md')}
    receipt=dict(schema=reader.SCHEMA+'.capsule-receipt',status='PASS',sources=sources,
        campaign_report=identity(output/'report.json'),saved_replay=identity(output/'saved-replay.json'),
        archive=identity(archive),manifest=identity(output/'manifest.json'),
        roundtrip_members_compared=len(observed),roundtrip_bytes_compared=manifest['uncompressed_bytes'],
        default101_image=report['runtime_image'],native_object_count=101,
        default102_claimed=False,default_execve_adopted=False,
        successful_default_execs=0,full_linux_acceptance='HOLD')
    write_json(output/'receipt.json',receipt)
    text=f'''# Default101 close_range / missing execve route evidence

This is a fresh actual default101 campaign. It is independent of the separately
composed default102 image. No result is borrowed from a later image.

- Eight PC/Q35 boots, 328 complete returns.
- 56 close_range calls: 40 successes and 16 EINVAL returns.
- 16 actual execve ENOSYS returns, zero successful default execs.
- Full original runtime verification, saved-memory replay, and three rejected
  report/return tampering controls.
- Capsule: {len(files)} regular files, {manifest['uncompressed_bytes']} uncompressed
  bytes. Every member's complete size and SHA-256 was checked after compression.

The capsule contains both complete run directories under campaign/ and
saved-replay/. manifest.json lists every member. report.json and saved-replay.json
are unchanged copies of their original receipts.

Source documentation is docs/disk-init-production-close-range-v1.md.
The exact guest image is {report['runtime_image']['sha256']}.

External runtime101 build artifacts and qualified compiler/tool dependencies
remain at their original recorded paths. They are not included in this capsule.
The saved reader intentionally retains those path/identity checks; the capsule
is not claimed to be independently relocatable or a self-contained toolchain.

This records adoption of bounded default close_range semantics and the
remaining default execve gap. default_execve_adopted=false and Linux acceptance
remains HOLD.
'''
    (output/'README.md').write_text(text)
    reader.verify_identities(report)
    result=dict(status='PASS',output=str(output),archive=identity(archive),
        members=len(files),uncompressed_bytes=manifest['uncompressed_bytes'],
        roundtrip_all_members=True,receipt=identity(output/'receipt.json'))
    print(json.dumps(result,sort_keys=True));return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('campaign','replay','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();package(args.campaign,args.replay,args.output)
if __name__=='__main__':main()
