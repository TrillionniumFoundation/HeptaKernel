#!/usr/bin/env python3
import pathlib,json,hashlib,sys
p=pathlib.Path(__file__).resolve().parent
index=json.loads((p/'index.json').read_text())
def read(row):
 raw=(p/row['path']).read_bytes();assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256'];return json.loads(raw)
d=read(index['header'])
for name in ('objects','observations'):d[name]=sum((read(row) for row in index[name]),[])
b=(json.dumps(d,sort_keys=True,indent=2)+'\n').encode();assert len(b)==index['receipt_bytes'] and hashlib.sha256(b).hexdigest()==index['receipt_sha256'];sys.stdout.buffer.write(b)
