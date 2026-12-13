#!/usr/bin/env python3
"""Verify published capsule bytes without extraction or campaign execution."""
from pathlib import Path
import argparse,gzip,hashlib,json,tarfile

def digest(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()

class JoinedParts:
    def __init__(self,paths):self.paths=iter(paths);self.stream=None
    def read(self,size):
        chunks=[]
        while size:
            if self.stream is None:
                path=next(self.paths,None)
                if path is None:break
                self.stream=path.open('rb')
            raw=self.stream.read(size)
            if raw:chunks.append(raw);size-=len(raw)
            else:self.stream.close();self.stream=None
        return b''.join(chunks)
    def close(self):
        if self.stream is not None:self.stream.close();self.stream=None

def main():
    if not __debug__:raise SystemExit('Capsule verification requires assertions')
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory',type=Path,default=Path(__file__).resolve().parent)
    parser.add_argument('--parts-dir',type=Path)
    args=parser.parse_args();directory=args.directory.resolve()
    report=json.loads((directory/'report.json').read_bytes());archive=report['archive']
    parts_dir=args.parts_dir.resolve() if args.parts_dir else directory
    index_path=directory/report['index']['file']
    assert report['index']['file']=='original-file-index.json.gz'
    assert index_path.stat().st_size==report['index']['bytes'] and digest(index_path)==report['index']['sha256']
    rows=json.loads(gzip.decompress(index_path.read_bytes()))
    by_name={row['archive_path']:row for row in rows}
    assert len(by_name)==len(rows)==report['archived_files']
    assert sum(row['bytes'] for row in rows)==report['original_bytes']
    names=[];whole=hashlib.sha256();total=0
    for number,row in enumerate(archive['parts'],1):
        assert row['file']==f'originals.tar.xz.part-{number:03d}'
        path=parts_dir/row['file'];raw=path.read_bytes()
        assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
        names.append(path);whole.update(raw);total+=len(raw)
    assert total==archive['bytes'] and whole.hexdigest()==archive['sha256']
    source=JoinedParts(names);captured={};count=0
    try:
        with tarfile.open(fileobj=source,mode='r|xz') as tar:
            for member,row in zip(tar,rows,strict=True):
                assert member.isfile() and member.name==row['archive_path']
                data=tar.extractfile(member).read()
                assert len(data)==row['bytes'] and hashlib.sha256(data).hexdigest()==row['sha256']
                if member.name=='execution/release-matrix-summary.json':captured[member.name]=json.loads(data)
                count+=1
    finally:source.close()
    assert count==len(rows)
    for row in report['changed_files']:
        actual=by_name['feature-source/'+row['path']]
        assert actual['bytes']==row['bytes'] and actual['sha256']==row['sha256']
    assert len(report['changed_files'])==report['source_file_count']
    for row in report['binding_predecessor_supplement']['files']:
        actual=by_name[row['archive_path']]
        assert actual['bytes']==row['bytes'] and actual['sha256']==row['sha256']
    freeze=by_name['execution/owned-piov2-feature-changes.json']
    assert freeze['sha256']==report['code_freeze_manifest']['sha256']
    matrix=captured['execution/release-matrix-summary.json']
    assert (matrix['boots'],matrix['actual_syscalls'],matrix['completed_returns'],matrix['native_host_calls'])==(
        report['boots'],report['actual_syscalls'],report['completed_returns'],report['native_host_calls'])
    for campaign in matrix['campaigns']:
        name=campaign['kind']+'/'+campaign['report_member'].split('/',1)[1]
        assert by_name[name]['sha256']==campaign['report_sha256']
        if campaign['kind']=='runtime':assert campaign['report_sha256']==report['runtime_report_sha256']
    verifier=report['portable_verifier'];assert verifier['file']=='verify_capsule.py'
    path=directory/verifier['file'];assert path.stat().st_size==verifier['bytes'] and digest(path)==verifier['sha256']
    assert by_name['execution/verify-piov2-capsule.py']['sha256']==verifier['sha256']
    print(json.dumps(dict(status='VERIFIED_CAPSULE_BYTES',archive_sha256=whole.hexdigest(),
        compressed_bytes=total,files=count,original_bytes=report['original_bytes'],
        source_files=report['source_file_count'],canonical_reports=len(matrix['campaigns']),
        campaigns_reexecuted=False,external_tool_binaries_verified=False,
        general_linux_compatibility_proved=False),sort_keys=True))

if __name__=='__main__':main()
