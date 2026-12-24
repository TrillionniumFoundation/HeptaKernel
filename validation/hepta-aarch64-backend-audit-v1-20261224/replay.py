#!/usr/bin/env python3
"""Validate preserved bytes only; never execute linked target artifacts."""
import pathlib as P,json,hashlib,tarfile,io,lzma
root=P.Path(__file__).resolve().parent
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
m=json.loads((root/'manifest.json').read_bytes())
z=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')));assert ident(z)==m['archive']
with tarfile.open(fileobj=io.BytesIO(lzma.decompress(z))) as t:
 assert all(x.isfile() for x in t.getmembers()) and len(t.getmembers())==len(m['members'])
 members={n.name:t.extractfile(n).read() for n in t.getmembers()}
assert {k:ident(v) for k,v in members.items()}==m['members']
r=json.loads(members['receipt.json']);q=json.loads(members['qemu-budget-receipt.json'])
assert members['receipt.json']==(root.parents[1]/'compatibility/hepta-aarch64-backend-audit-v1-local-receipt.json').read_bytes()
assert members['qemu-budget-receipt.json']==(root.parents[1]/'compatibility/hepta-aarch64-qemu-budget-v1-local-receipt.json').read_bytes()
assert r['aarch64_object']==ident(members['cold_a/core.o']) and r['fixture_source']==ident(members['reference.c'])
assert r['hosted_producer']==json.loads(members['cold_a/producer.json'])
for opt,v in r['original_C_profiles'].items():
 assert v['aarch64_c_caller']==ident(members['caller_'+opt+'.o']) and v['aarch64_linked_unexecuted']==ident(members['target_'+opt]) and v['target_execution']=='HOLD'
assert q['lower_bound_without_emulator_or_uring_bytes']>q['budget'] and not q['qemu_execution_attempted']
assert r['native_physical_target_hia']=='HOLD' and r['target_value_differential'].startswith('HOLD')
print('PASS',len(members),'object/link artifact identities and explicit execution HOLD')
