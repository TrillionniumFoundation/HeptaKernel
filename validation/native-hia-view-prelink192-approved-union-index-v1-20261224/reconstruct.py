import pathlib,json,hashlib,sys
p=pathlib.Path(__file__).resolve().parent;i=json.loads((p/'index.json').read_text())
def get(root,x):
 b=(root/x['path']).read_bytes();assert len(b)==x['bytes'] and hashlib.sha256(b).hexdigest()==x['sha256'];return json.loads(b)
r=get(p,i['header'])
for k in ('observations','benchmark'):r[k]=sum((get(p,x) for x in i[k]),[])
old=p.parent/'native-hia-view-prelink192-approved-union-v1-20261224'
j=(old/'index.json').read_bytes();assert hashlib.sha1(b'blob '+str(len(j)).encode()+b'\0'+j).hexdigest()==i['objects_prior_index_blob']
r['objects']=sum((get(old,x) for x in json.loads(j)['objects']),[])
b=(json.dumps(r,sort_keys=True,indent=2)+'\n').encode();assert len(b)==i['receipt_bytes'] and hashlib.sha256(b).hexdigest()==i['receipt_sha256'];sys.stdout.buffer.write(b)
