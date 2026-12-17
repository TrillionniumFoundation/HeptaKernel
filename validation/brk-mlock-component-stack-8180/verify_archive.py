#!/usr/bin/env python3
"""Independently read a completed data-only archive; never extract or execute it."""
import base64
import hashlib
import io
import json
from pathlib import Path
import tarfile

ROOT=Path(__file__).resolve().parent

def identity(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())

def need(ok,message):
    if not ok:raise ValueError(message)

def main():
    exported=ROOT/'exported';mr=(exported/'archive-manifest.json').read_bytes();m=json.loads(mr)
    ar=(exported/'originals.tar.gz').read_bytes();need(identity(ar)==m['archive'],'whole archive identity')
    pieces=[]
    for row in m['parts']:
        raw=Path(row['local_path']).read_bytes()
        need(identity(raw)=={k:row['sha' if k=='git_blob' else k] for k in ('bytes','sha256','git_blob')},'base64 transport file identity')
        need(raw.endswith(b'\n') and b'\n' not in raw[:-1],'one canonical base64 line')
        chunk=base64.b64decode(raw[:-1],validate=True)
        need(base64.b64encode(chunk)+b'\n'==raw and identity(chunk)==row['raw_chunk'],'whole original chunk bytes')
        need(row['raw_offset']==sum(len(x) for x in pieces),'sequential chunk offsets');pieces.append(chunk)
    need(b''.join(pieces)==ar,'all transport chunks reconstruct exact archive')
    members={}
    with tarfile.open(fileobj=io.BytesIO(ar),mode='r|gz') as tar:
        for member in tar:
            need(member.isfile() and member.name not in members and member.mode==0o600 and member.mtime==0,
                 'unique regular inert member')
            raw=tar.extractfile(member).read();need(len(raw)==member.size,'complete member bytes');members[member.name]=raw
    need(len(members)==m['archive_members']==144,'whole member inventory')
    need(set(members)=={r['archive_member'] for r in m['files']}|{'custody.json'},'no missing or added members')
    custody_raw=members['custody.json'];need(identity(custody_raw)==m['custody'],'complete custody identity')
    custody=json.loads(custody_raw);need(custody['original_files']==m['files'] and custody['original_json_reserialized'] is False,'complete logical custody')
    need(len(m['files'])==m['original_file_count']==153,'complete logical file inventory')
    for row in m['files']:
        raw=members[row['archive_member']];need(identity(raw)=={k:row[k] for k in ('bytes','sha256','git_blob')},'original member identity')
        need(Path(row['original_path']).read_bytes()==raw,'whole original file reread')
    need((ROOT/'export-specification.json').read_bytes() and identity((ROOT/'export-specification.json').read_bytes())==custody['spec'],'exact export specification')
    report=dict(schema='heptakernel.brk-mlock-stack-independent-archive-review.v1',status='PASS',archive=identity(ar),
        archive_manifest=identity(mr),archive_members=len(members),logical_original_files=len(m['files']),
        original_file_bytes=sum(r['bytes'] for r in m['files']),unique_regular_raw_bytes=sum(len(v) for k,v in members.items() if k!='custody.json'),
        parts=len(pieces),every_original_file_full_byte_reread=True,every_member_full_byte_verified=True,
        full_transport_reconstruction_verified=True,original_JSON_reserialized=False,
        subprocesses=0,compiler_calls=0,linker_calls=0,Analyzer_calls=0,objdump_calls=0,subject_calls=0,provider_calls=0,guest_calls=0)
    raw=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode();p=ROOT/'archive-verification.json'
    try:
        with p.open('xb') as out:need(out.write(raw)==len(raw),'full receipt write')
        p.chmod(0o600);need(p.read_bytes()==raw,'full receipt self readback')
    except BaseException:
        p.unlink(missing_ok=True);raise
    print(json.dumps(dict(status='PASS',review=identity(raw),archive_members=len(members),parts=len(pieces)),sort_keys=True))

if __name__=='__main__':main()
