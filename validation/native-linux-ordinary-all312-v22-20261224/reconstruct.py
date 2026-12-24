#!/usr/bin/env python3
"""Recover the byte-exact complete independently observed 312-entry receipt."""
import hashlib,json,pathlib
p=pathlib.Path(__file__).resolve().parent;i=json.loads((p/'receipt-index.json').read_bytes())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
parts={}
for name,v in i['parts'].items():
 b=(p/name).read_bytes();assert ident(b)==v;parts[name]=json.loads(b)
z=dict(i['summary'])
z['math_all_221_local_bounds']={k[5:-5]:v for k,v in parts.items() if k.startswith('math-')}
z['combos']={k[6:-5]:v for k,v in parts.items() if k.startswith('combo-')}
r=(json.dumps(z,sort_keys=True,indent=2)+'\n').encode()
assert ident(r)==i['original_monolithic_receipt']
print(json.dumps({'status':z['status'],'actual_native_calls':z['actual_native_calls'],'reconstructed':ident(r)}))
