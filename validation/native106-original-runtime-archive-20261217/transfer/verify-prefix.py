import base64,hashlib,json
from pathlib import Path
root=Path('/tmp/heptakernel-284970-archive-download')
manifest=json.loads(Path('/tmp/heptakernel-284970-archive-recovered/transfer-manifest.json').read_bytes())
pages=manifest['artifacts']['originals.tar.xz']['pages'];expected={r['path']:r for r in pages};seen={}
for file in sorted(root.glob('batch*.json')):
    batch=json.loads(file.read_bytes());assert not batch['truncated']
    for item in batch['files']:
        page=expected[item['path']];encoded=item['text'].encode();data=base64.b64decode(encoded,validate=True)
        assert len(encoded)==item['size']==page['base64_identity']['bytes']
        assert hashlib.sha256(encoded).hexdigest()==item['sha256']==page['base64_identity']['sha256']
        assert hashlib.sha256(data).hexdigest()==page['sha256'] and len(data)==page['bytes']
        assert page['offset'] not in seen;seen[page['offset']]=data
position=0;chunks=[]
for offset,data in sorted(seen.items()):
    assert offset==position;position+=len(data);chunks.append(data)
prefix=b''.join(chunks);path=root/'verified-prefix.bin';path.write_bytes(prefix)
report=dict(schema='heptakernel.completed106-archive-transfer-progress.v1',status='VERIFIED_PARTIAL',
 total_archive_bytes=6144632,complete_archive_received=False,received_pages=len(seen),total_pages=129,
 received_bytes=len(prefix),prefix=dict(bytes=len(prefix),sha256=hashlib.sha256(prefix).hexdigest(),
 git_blob_sha1=hashlib.sha1(b'blob '+str(len(prefix)).encode()+b'\0'+prefix).hexdigest()),
 all_received_base64_and_decoded_page_sha256_match_original_manifest=True,new_native_guest_linux_executions=0)
(root/'verified-prefix.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,sort_keys=True))
