import base64,gzip,hashlib,json,lzma,sys,tarfile,time
from pathlib import Path
root=Path('/tmp/heptakernel-284970-waitid-archive-download')
root.mkdir(exist_ok=True)
archive=root/'originals.tar.xz'
expected={'bytes': 9805356, 'sha256': '5f98ef58ead05ae49ce4ad70c2f69659e64c851f7152d5ba776d4597a6617dba', 'git_blob_sha1': '0c2b070c2e21ce915f5cc16528b88d7029b4c6a9'}
def identity(path):
    size=path.stat().st_size;sha=hashlib.sha256();git=hashlib.sha1(b'blob '+str(size).encode()+b'\0');count=0
    with path.open('rb') as f:
        for data in iter(lambda:f.read(1048576),b''):sha.update(data);git.update(data);count+=len(data)
    assert count==size
    return dict(bytes=size,sha256=sha.hexdigest(),git_blob_sha1=git.hexdigest())
def pairs(values):
    out={}
    for k,v in values:
        assert k not in out
        out[k]=v
    return out
started=time.monotonic()
assert identity(archive)==expected
index=None;objects=None;seen=[];total=0;padding=0
with archive.open('rb') as raw,lzma.LZMAFile(raw,'rb') as decoded:
    with tarfile.open(fileobj=decoded,mode='r|') as tar:
        for member in tar:
            assert member.type==tarfile.REGTYPE and member.mode==0o600 and member.uid==member.gid==0 and member.mtime==0
            assert not member.linkname and not member.pax_headers and not member.uname and not member.gname
            stream=tar.extractfile(member);assert stream is not None
            if index is None:
                assert member.name=='index.json'
                data=stream.read();assert len(data)==member.size==3775160
                assert hashlib.sha256(data).hexdigest()=='91833c276aef77103486a14778efc0b1ed75d53bda34d4753d8152cd246698a1'
                assert hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()=='1ee1a8282415b6cc82f72bc480682afb76d71ffc'
                (root/'index.json').write_bytes(data);index=json.loads(data,object_pairs_hook=pairs)
                objects={row['member']:row for row in index['objects']}
                assert len(objects)==len(index['objects'])==3047
                order=['index.json',*[row['member'] for row in index['objects']]]
            else:
                item=objects[member.name];assert member.size==item['bytes']
                sha=hashlib.sha256();git=hashlib.sha1(b'blob '+str(member.size).encode()+b'\0');count=0
                for data in iter(lambda:stream.read(1048576),b''):sha.update(data);git.update(data);count+=len(data)
                assert count==member.size
                assert sha.hexdigest()==item['sha256'] and git.hexdigest()==item['git_blob_sha1']
                total+=count
            assert member.name==order[len(seen)];seen.append(member.name)
        assert seen==order
        for data in iter(lambda:tar.fileobj.read(1048576),b''):
            assert not any(data);padding+=len(data)
        assert padding>=512
entries=index['entries'];assert len(entries)==index['entry_count']==3361
assert len({row['name'] for row in entries})==len(entries)
kinds={}
for row in entries:
    name=Path(row['name']);assert not name.is_absolute() and '..' not in name.parts
    kinds[row['kind']]=kinds.get(row['kind'],0)+1
    if row['kind']=='regular':
        item=objects[row['object_member']]
        assert row['size']==item['bytes'] and row['sha256']==item['sha256'] and row['git_blob_sha1']==item['git_blob_sha1']
assert kinds=={'regular': 3267, 'directory': 94}
assert sum(row['size'] for row in entries if row['kind']=='regular')==59522749
assert total==55107280
with (root/'index.json').open('rb') as src,(root/'index.json.gz').open('wb') as out:
    with gzip.GzipFile(filename='',mode='wb',fileobj=out,compresslevel=9,mtime=0) as zipped:
        for data in iter(lambda:src.read(1048576),b''):zipped.write(data)
with gzip.open(root/'index.json.gz','rb') as f:
    sha=hashlib.sha256();count=0
    for data in iter(lambda:f.read(1048576),b''):sha.update(data);count+=len(data)
assert count==3775160 and sha.hexdigest()=='91833c276aef77103486a14778efc0b1ed75d53bda34d4753d8152cd246698a1'
report=dict(schema='heptakernel.completed-waitid-admission-offline-archive-readback.v1',status='PASS',archive=identity(archive),
 index=identity(root/'index.json'),derived_index_gzip=identity(root/'index.json.gz'),tar_members=len(seen),
 unique_objects=len(objects),decoded_original_object_bytes=total,original_paths=len(entries),original_kinds=kinds,
 logical_original_file_bytes=59522749,all_object_sha256_and_git_sha1_recomputed=True,
 all_index_entries_bind_checked_objects=True,original_index_bytes_exact=True,full_xz_stream_read=True,
 source_reports_reencoded=False,new_native_guest_linux_executions=0,duration_seconds=time.monotonic()-started)
(root/'offline-readback.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,sort_keys=True))
