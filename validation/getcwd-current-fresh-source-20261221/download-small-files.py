import hashlib,json,pathlib,sys,os
root=pathlib.Path('/tmp/heptakernel-279157f5dc56/delivery-fresh102-r1')
data=json.loads(sys.argv[1]); assert data['truncated'] is False
args=pathlib.Path('/proc/self/cmdline').read_bytes().split(b'\0')
(root/'download-small-files.py').write_bytes(args[args.index(b'-c')+1])
receipts=[]
for item in data['files']:
 p=pathlib.Path(item['path']);assert p.parent==pathlib.Path('/home/qian-qi/heptakernel-279157f5dc56/evidence-build-r1')
 raw=item['text'].encode();assert item['eof'] is True and len(raw)==item['size'] and hashlib.sha256(raw).hexdigest()==item['sha256']
 path=root/p.name
 with path.open('xb') as stream:stream.write(raw)
 receipts.append({k:v for k,v in item.items() if k!='text'})
pub=json.loads((root/'publication-files.json').read_bytes())
for row in pub['files']:
 p=pathlib.Path(row['path'])
 if p.parent.name=='parts':continue
 raw=(root/p.name).read_bytes();assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
 os.chmod(root/p.name,row['mode'])
record=dict(status='PASS',schema='heptakernel.small-evidence-metadata-transfer.v1',host='rog',files=receipts,atomic_snapshot=False,all_publication_member_bytes_verified=True)
(root/'metadata-download-receipt.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
print(json.dumps({'status':'PASS','files':len(receipts),'bytes':sum(row['size'] for row in receipts)}))
