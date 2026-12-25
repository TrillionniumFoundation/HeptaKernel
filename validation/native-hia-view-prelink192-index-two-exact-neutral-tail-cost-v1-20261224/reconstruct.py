import pathlib,json,hashlib,sys
p=pathlib.Path(__file__).resolve().parent;i=json.loads((p/'index.json').read_text())
def get(x):
 b=(p/x['path']).read_bytes();assert len(b)==x['bytes'] and hashlib.sha256(b).hexdigest()==x['sha256'];return json.loads(b)
r=get(i['header']);r['precheck']=get(i['precheck']);r['blocks']=[get(x) for x in i['blocks']];r['summary']=get(i['summary'])
b=(json.dumps(r,sort_keys=True,indent=2)+'\n').encode();assert len(b)==i['receipt_bytes'] and hashlib.sha256(b).hexdigest()==i['receipt_sha256'];sys.stdout.buffer.write(b)
