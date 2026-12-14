#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Transcode and verify the complete saved wait4 evidence; no subject execution."""
import argparse,datetime,gzip,hashlib,json,lzma,tarfile
from pathlib import Path
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--directory',type=Path,required=True)
args=parser.parse_args();base=args.directory.resolve()
original=base/'8950d002-complete-local-qualification.tar.gz'
target=base/'8950d002-complete-local-qualification.tar.xz'
temporary=target.with_suffix(target.suffix+'.partial')
manifest_path=base/'complete-file-manifest.json'
def identity(path):
    h=hashlib.sha256();count=0
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''):
            h.update(block);count+=len(block)
    return dict(path=str(path),bytes=count,sha256=h.hexdigest())
started=datetime.datetime.now(datetime.timezone.utc).isoformat()
before=identity(original)
assert before['bytes']==23770621
assert before['sha256']=='63457c46cf9898dde4b9f21a1bed025f8e597d1fe7f90b88f8e1cdcf7272c92f'
manifest_bytes=manifest_path.read_bytes()
assert hashlib.sha256(manifest_bytes).hexdigest()=='1dc86235aa22288140bb20fd74c608a30497aff4a31f3f2768cbd590e23f012e'
manifest=json.loads(manifest_bytes);expected=dict(manifest['files'])
expected['complete-file-manifest.json']=dict(bytes=len(manifest_bytes),sha256=hashlib.sha256(manifest_bytes).hexdigest())
assert len(expected)==4256
assert not target.exists() and not temporary.exists()
tar_hash=hashlib.sha256();tar_bytes=0
compressor=lzma.LZMACompressor(format=lzma.FORMAT_XZ,check=lzma.CHECK_CRC64,preset=6|lzma.PRESET_EXTREME)
with gzip.open(original,'rb') as source,temporary.open('wb') as output:
    for block in iter(lambda:source.read(1024*1024),b''):
        tar_hash.update(block);tar_bytes+=len(block)
        output.write(compressor.compress(block))
    output.write(compressor.flush())
temporary.replace(target)
decoded_hash=hashlib.sha256();decoded_bytes=0
with lzma.open(target,'rb') as source:
    for block in iter(lambda:source.read(1024*1024),b''):
        decoded_hash.update(block);decoded_bytes+=len(block)
assert decoded_bytes==tar_bytes and decoded_hash.digest()==tar_hash.digest()
seen={}
with tarfile.open(target,'r:xz') as archive:
    for entry in archive:
        assert entry.isfile() and entry.name in expected and entry.name not in seen
        h=hashlib.sha256();count=0
        with archive.extractfile(entry) as stream:
            for block in iter(lambda:stream.read(1024*1024),b''):
                h.update(block);count+=len(block)
        observed=dict(bytes=count,sha256=h.hexdigest())
        assert observed==expected[entry.name],entry.name
        seen[entry.name]=observed
assert seen==expected
assert identity(original)==before
xz=identity(target);assert identity(target)==xz
receipt=dict(schema='heptakernel.task-wait4-plan-complete-local-xz.v1',status='PASS',
    source_commit='8950d002ae8405a2a8462664c8f505ad62f86fe5',
    previous_evidence_commit='9eb4bf7804272353a297dbd3950f7252eeabae4f',
    started_utc=started,finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
    archive=xz,original_gzip_archive=before,
    exact_same_uncompressed_tar_stream=dict(bytes=tar_bytes,sha256=tar_hash.hexdigest()),
    compression=dict(format='xz',preset=6,extreme=True,check='CRC64'),
    manifest=identity(manifest_path),archive_member_count=len(seen),
    original_file_count=4255,original_bytes=136265099,
    all_members_roundtrip_sha256_verified=True,
    all_tar_headers_padding_and_file_bytes_preserved=True,
    original_gzip_unchanged=True,durable_xz_whole_bytes_reread=True,
    subject_native_entries_added=0,linux_executions_added=0,guest_executions_added=0,
    runtime_qualified=False,default_wait4_qualified=False)
(base/'xz-archive-receipt.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
print(json.dumps(receipt,sort_keys=True))
