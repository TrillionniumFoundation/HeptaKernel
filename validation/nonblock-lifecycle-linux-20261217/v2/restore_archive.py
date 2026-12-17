#!/usr/bin/env python3
"""Restore version-bound component bytes from the committed transport chunks."""
import argparse,base64,hashlib,json,tarfile
from pathlib import Path
def sha(raw):return hashlib.sha256(raw).hexdigest()
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence-dir',type=Path,required=True)
    parser.add_argument('--output-dir',type=Path,required=True)
    args=parser.parse_args()
    evidence=args.evidence_dir.resolve();output=args.output_dir.resolve()
    index=json.loads((evidence/'transport-index.json').read_bytes())
    assert index['schema']=='heptakernel.version-bound-binary-transport.v1'
    output.mkdir(parents=True,exist_ok=False)
    names={'report':'component-report.json','manifest':'archive-receipt.json','archive':'component-artifacts.tar.gz'}
    restored={}
    for spec in index['files']:
        content=bytearray();expected_offset=0
        for part in spec['chunks']:
            item=json.loads((evidence/part['evidence_path']).read_bytes())
            assert item['offset']==part['offset']==expected_offset
            assert item['version']==spec['version'] and item['size']==spec['bytes']
            raw=base64.b64decode(item['data_base64'],validate=True)
            assert len(raw)==part['bytes']==item['next_offset']-item['offset']
            assert sha(raw)==part['sha256']==item['chunk_sha256']
            content.extend(raw);expected_offset+=len(raw)
        assert len(content)==spec['bytes'] and sha(content)==spec['sha256']
        target=output/names[spec['kind']];target.write_bytes(content)
        restored[spec['kind']]=dict(path=str(target),bytes=len(content),sha256=sha(content))
    manifest=json.loads((output/'archive-receipt.json').read_bytes())
    with tarfile.open(output/'component-artifacts.tar.gz','r:gz') as archive:
        members=archive.getmembers()
        assert len(members)==manifest['member_count']==577
        assert len({member.name for member in members})==len(members)
        assert {member.name for member in members}==set(manifest['members'])
        for member in members:
            assert member.isfile()
            raw=archive.extractfile(member).read();expected=manifest['members'][member.name]
            assert len(raw)==member.size==expected['bytes'] and sha(raw)==expected['sha256']
    report=json.loads((output/'component-report.json').read_bytes())
    assert report['status']=='PASS' and report['heptakernel_guest_executions']==0
    print(json.dumps(dict(status='RESTORED_AND_HASH_VERIFIED',files=restored,archive_members=577,
        new_Linux_or_HIA_executions=0),sort_keys=True))
if __name__=='__main__':main()
