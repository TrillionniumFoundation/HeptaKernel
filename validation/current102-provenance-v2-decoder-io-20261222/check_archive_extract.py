#!/usr/bin/env python3
"""Independent member readback and bounded source extraction; executes no tests."""
from pathlib import Path, PurePosixPath
import hashlib, json, shutil, tarfile
HERE=Path(__file__).resolve().parent
OUTPUT=HERE
archive=OUTPUT/'raw-evidence.tar.xz'
destination=HERE/'extracted-current-source'
assert not destination.exists()
assert shutil.disk_usage(HERE).free>12*1024*1024
with archive.open('rb') as stream:
    archive_sha=hashlib.file_digest(stream,'sha256').hexdigest()
assert archive_sha=='b3d49d6ab096f8551116dc46f70cddf20d2ba4829c8e3ab1f88c196c89f954c0'
destination.mkdir()
seen=set();extracted={};manifest=None
with tarfile.open(archive,'r|xz') as tar:
    for item in tar:
        assert item.isfile() and item.name not in seen
        path=PurePosixPath(item.name)
        assert not path.is_absolute() and '..' not in path.parts
        seen.add(item.name)
        if item.name=='manifest.json':
            raw=tar.extractfile(item).read()
            assert hashlib.sha256(raw).hexdigest()=='f95e4d6f971a47aa92113d7517af402be262318fba13e688c242916ffc31ce67'
            manifest=json.loads(raw)
            continue
        assert manifest is not None
        row=manifest['members'][item.name]
        assert item.size==row['bytes'] and item.mode==row['mode']
        with tar.extractfile(item) as stream:
            if item.name.startswith('current/HeptaKernel/'):
                raw=stream.read()
                assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
                relative=item.name[len('current/HeptaKernel/'):]
                target=destination/relative;target.parent.mkdir(parents=True,exist_ok=True)
                target.write_bytes(raw);target.chmod(row['mode'])
                assert target.read_bytes()==raw
                extracted[relative]=dict(bytes=len(raw),sha256=row['sha256'],mode=row['mode'])
            else:
                assert hashlib.file_digest(stream,'sha256').hexdigest()==row['sha256']
assert seen==set(manifest['members'])|{'manifest.json'}
for relative,row in extracted.items():
    path=destination/relative;raw=path.read_bytes()
    assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
    assert path.stat().st_mode&0o777==row['mode']
assert len(extracted)==337
with archive.open('rb') as stream:
    assert hashlib.file_digest(stream,'sha256').hexdigest()==archive_sha
result=dict(schema='heptakernel.provenance-v2-decoder-io-independent-readback.v1',status='PASS',
    archive_sha256=archive_sha,complete_members_reread=len(seen),extracted_source_files=len(extracted),
    extracted_source_bytes=sum(row['bytes'] for row in extracted.values()),
    complete_extracted_bytes_and_modes_reread=True,receipt_paths_rewritten=False,
    tests_reexecuted=0,native_compilations=0,guest_executions=0,full_image_differential_qualified=False,
    driver=dict(bytes=Path(__file__).stat().st_size,sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()))
(OUTPUT/'independent-readback.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
print(json.dumps(result,sort_keys=True))
