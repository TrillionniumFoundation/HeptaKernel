#!/usr/bin/env python3
"""Verify and reconstruct exact actual native qualification receipt."""
import json,hashlib
from pathlib import Path
p=Path(__file__).resolve().parent;i=json.loads((p/'receipt-index.json').read_bytes())
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
r=dict(i['summary'])
for key,parts in i['parts'].items():
 rows=[]
 for spec in parts:
  b=(p/spec['file']).read_bytes();assert ident(b)=={k:spec[k] for k in ['bytes','sha256']}
  rows.extend(json.loads(b))
 r[key]=rows
raw=(json.dumps(r,sort_keys=True,indent=2)+'\n').encode();assert ident(raw)==i['exact_monolithic_receipt']
assert r['status']=='PASS_INDEPENDENT_ORDINARY_PRELINK192'
assert r['candidate_object_executions']==0 and not r['giant_274_linked']
print(json.dumps({'actual_receipt':ident(raw),'status':r['status'],'actual_positive_cases':r['actual_positive_cases'],'actual_negative_cases':r['actual_negative_cases'],'protected_no_touch_cases':r['protected_no_touch_cases']}))
