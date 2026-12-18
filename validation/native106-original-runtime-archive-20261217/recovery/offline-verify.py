import base64,gzip,hashlib,json,lzma,sys,tarfile,time
from pathlib import Path
root=Path('/tmp/heptakernel-284970-archive-download')
root.mkdir(exist_ok=True)
archive=root/'originals.tar.xz'
expected={'bytes':6144632,'sha256':'22709f8e73825d1f1676a574de7ccfb44e679fdd58a0c9a2cd65d9af70f15a07','git_blob_sha1':'9b1e2c45e349903915dd88ecd54f9f66e9eb9823'}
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
                data=stream.read();assert len(data)==member.size==39330308
                assert hashlib.sha256(data).hexdigest()=='9da1440f065736a2364af1237b833eec28372f5e38ae1351c691e9a4ee532ff0'
                assert hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()=='d98fb2cdb3e08dd651a8ab6bc449d4a4e3eb6a77'
                (root/'index.json').write_bytes(data);index=json.loads(data,object_pairs_hook=pairs)
                objects={row['member']:row for row in index['objects']}
                assert len(objects)==len(index['objects'])==1145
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
entries=index['entries'];assert len(entries)==index['entry_count']==26242
assert len({row['name'] for row in entries})==len(entries)
kinds={}
for row in entries:
    name=Path(row['name']);assert not name.is_absolute() and '..' not in name.parts
    kinds[row['kind']]=kinds.get(row['kind'],0)+1
    if row['kind']=='regular':
        item=objects[row['object_member']]
        assert row['size']==item['bytes'] and row['sha256']==item['sha256'] and row['git_blob_sha1']==item['git_blob_sha1']
assert kinds=={'regular':24558,'directory':1680,'symlink':4}
assert sum(row['size'] for row in entries if row['kind']=='regular')==1330062365
assert total==854025644
with (root/'index.json').open('rb') as src,(root/'index.json.gz').open('wb') as out:
    with gzip.GzipFile(filename='',mode='wb',fileobj=out,compresslevel=9,mtime=0) as zipped:
        for data in iter(lambda:src.read(1048576),b''):zipped.write(data)
with gzip.open(root/'index.json.gz','rb') as f:
    sha=hashlib.sha256();count=0
    for data in iter(lambda:f.read(1048576),b''):sha.update(data);count+=len(data)
assert count==39330308 and sha.hexdigest()=='9da1440f065736a2364af1237b833eec28372f5e38ae1351c691e9a4ee532ff0'
report=dict(schema='heptakernel.completed106-offline-archive-readback.v1',status='PASS',archive=identity(archive),
 index=identity(root/'index.json'),derived_index_gzip=identity(root/'index.json.gz'),tar_members=len(seen),
 unique_objects=len(objects),decoded_original_object_bytes=total,original_paths=len(entries),original_kinds=kinds,
 logical_original_file_bytes=1330062365,all_object_sha256_and_git_sha1_recomputed=True,
 all_index_entries_bind_checked_objects=True,original_index_bytes_exact=True,full_xz_stream_read=True,
 source_reports_reencoded=False,new_native_guest_linux_executions=0,duration_seconds=time.monotonic()-started)
(root/'offline-readback.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,sort_keys=True))
