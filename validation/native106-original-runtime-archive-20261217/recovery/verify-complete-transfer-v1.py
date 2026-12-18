import base64,hashlib,json,time
from pathlib import Path
root=Path('/tmp/heptakernel-284970-archive-download')
manifest_path=Path('/tmp/heptakernel-284970-archive-recovered/transfer-manifest.json')
def identity(data):
    return {'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()}
def unique_pairs(rows):
    out={}
    for key,value in rows:
        assert key not in out
        out[key]=value
    return out
started=time.monotonic()
manifest_raw=manifest_path.read_bytes()
assert identity(manifest_raw)=={'bytes':121851,'sha256':'62432834285f36a4f2b43abea86cb2904bc3ab229116d927d2fc17b863f077ba','git_blob_sha1':'515b6dcef3c8a252d17890f7a8ef44c50825776e'}
manifest=json.loads(manifest_raw,object_pairs_hook=unique_pairs)
artifact=manifest['artifacts']['originals.tar.xz']
pages=artifact['pages'];assert len(pages)==129
expected={r['path']:r for r in pages};assert len(expected)==len(pages)
seen={};responses=[]
for file in sorted(root.glob('batch*.json')):
    raw=file.read_bytes();batch=json.loads(raw,object_pairs_hook=unique_pairs)
    assert batch['truncated'] is False
    assert batch['encoding']=='utf-8' and batch['atomic_snapshot'] is False
    assert batch['snapshot_scope']=='independent_file'
    assert 1<=len(batch['files'])<=16
    responses.append({'path':str(file),**identity(raw)})
    for item in batch['files']:
        page=expected[item['path']]
        assert item['eof'] is True
        encoded=item['text'].encode('ascii')
        encoded_id=identity(encoded)
        assert encoded_id=={k:page['base64_identity'][k] for k in ('bytes','sha256','git_blob_sha1')}
        assert len(encoded)==item['size'] and encoded_id['sha256']==item['sha256']
        data=base64.b64decode(encoded,validate=True)
        assert len(data)==page['bytes'] and hashlib.sha256(data).hexdigest()==page['sha256']
        assert page['offset'] not in seen
        seen[page['offset']]={'raw':data,'base64':encoded,'page':page,'version':item['version']}
assert len(seen)==129
position=0;chunks=[];encoded_chunks=[];verified=[]
for offset,item in sorted(seen.items()):
    assert offset==position
    data=item['raw'];position+=len(data);chunks.append(data);encoded_chunks.append(item['base64'])
    verified.append({'offset':offset,**identity(data),'original_version':item['version'],
                     'source_page':item['page']['path'],'encoded_identity':identity(item['base64'])})
data=b''.join(chunks);encoded=b''.join(encoded_chunks)
assert base64.b64decode(encoded,validate=True)==data
archive_identity=identity(data)
assert archive_identity=={k:artifact['identity'][k] for k in ('bytes','sha256','git_blob_sha1')}
assert archive_identity=={'bytes':6144632,'sha256':'22709f8e73825d1f1676a574de7ccfb44e679fdd58a0c9a2cd65d9af70f15a07','git_blob_sha1':'9b1e2c45e349903915dd88ecd54f9f66e9eb9823'}
for path,content in ((root/'originals.tar.xz',data),(root/'originals.tar.xz.base64',encoded)):
    with path.open('xb') as out:out.write(content)
    assert path.read_bytes()==content
report={'schema':'heptakernel.completed106-archive-complete-transfer-readback.v1','status':'PASS',
        'complete_archive_received':True,'archive':archive_identity,'base64':identity(encoded),
        'transfer_manifest':identity(manifest_raw),'received_pages':len(seen),'total_pages':129,
        'page_records':verified,'original_read_responses':responses,
        'each_encoded_page_sha256_and_git_sha1_verified':True,'each_decoded_page_sha256_verified':True,
        'whole_archive_size_sha256_and_git_sha1_verified':True,'original_source_files_written':False,
        'new_native_guest_linux_executions':0,'duration_seconds':time.monotonic()-started}
out=root/'complete-transfer-readback.json'
with out.open('x') as f:f.write(json.dumps(report,indent=2)+'\n')
print(json.dumps({k:v for k,v in report.items() if k not in ('page_records','original_read_responses')},sort_keys=True))
