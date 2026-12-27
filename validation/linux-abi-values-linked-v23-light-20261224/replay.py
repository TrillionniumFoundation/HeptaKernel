#!/usr/bin/env python3
"""Verify archived actual 160-object set and common/previous provider identities."""
import hashlib,io,json,tarfile,tempfile,subprocess
from pathlib import Path
root=Path(__file__).resolve().parent
m=json.loads((root/'manifest.json').read_bytes());r=json.loads((root/'receipt.json').read_bytes())
def h(b):return hashlib.sha256(b).hexdigest()
a=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')))
assert len(a)==m['archive_bytes'] and h(a)==m['archive_sha256'] and h((root/'receipt.json').read_bytes())==m['receipt_sha256']
with tarfile.open(fileobj=io.BytesIO(a),mode='r:xz') as t:
 names=t.getnames();assert len(names)==len(set(names)) and set(names)==set(m['members'])
 rows={n:t.extractfile(n).read() for n in names}
assert all(len(v)==m['members'][k]['bytes'] and h(v)==m['members'][k]['sha256'] for k,v in rows.items())
assert len(r['active_objects'])==47 and len(r['active_symbols'])==160
for n,x in r['active_objects'].items():assert h(rows[f'objects/{n}.o'])==x['sha256']
assert h(rows['providers/provider.so'])==r['provider']['sha256'] and h(rows['providers/previous144_a.so'])==r['prior_active144_reconstructed_exact_both']['sha256']
for n,x in r['new_suites_only'].items():assert h(rows[f'joint-suites/{n}/receipt.json'])==x['actual_joint_receipt']['sha256']
with tempfile.TemporaryDirectory() as d:
 p=Path(d)/'provider.so';p.write_bytes(rows['providers/provider.so'])
 names=sorted(line.split()[-1] for line in subprocess.check_output(['nm','-D','--defined-only',str(p)]).decode().splitlines())
 assert names==sorted(r['active_symbols'])
print('PASS',len(rows),'archive members, 47 actual objects / 160 exports, exact old 144 provider, 2 joint original receipts')
