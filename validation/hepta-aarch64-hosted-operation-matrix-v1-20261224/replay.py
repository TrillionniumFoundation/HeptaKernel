#!/usr/bin/env python3
"""Exact archive byte verification; no archived binary execution."""
import pathlib as P,io,lzma,tarfile,json,hashlib
root=P.Path(__file__).resolve().parent
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
m=json.loads((root/'manifest.json').read_bytes());z=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')))
assert ident(z)==m['archive']
with tarfile.open(fileobj=io.BytesIO(lzma.decompress(z))) as t:
 assert all(x.isfile() for x in t.getmembers()) and len(t.getmembers())==len(m['members'])
 d={x.name:t.extractfile(x).read() for x in t.getmembers()}
assert {k:ident(v) for k,v in d.items()}==m['members']
r=json.loads(d['receipt.json'])
assert d['receipt.json']==(root.parents[1]/'compatibility/hepta-aarch64-hosted-operation-matrix-v1-local-receipt.json').read_bytes()
assert r['source']==ident(d['matrix.c']) and r['machine_object']==ident(d['cold_a/core.o'])
assert r['producer']==json.loads(d['cold_a/producer.json'])
assert r['function_count']==57 and r['rows_per_positive_profile']==6892
for opt,v in r['host_C'].items():assert v['binary']==ident(d['host_'+opt])
for label,v in r['actual_A64_QEMU_target_profiles'].items():
 n='target_'+label if label in ('O0','O2') else 'wrong_expected' if label=='wrong_HIA_expected' else label
 assert v['binary']==ident(d['cold_a/'+n]) and v['caller']==ident(d['cold_a/'+n+'.o'])
 if 'source' in v:assert v['source']==ident(d[label+'.c'])
assert r['two_independent_cold_objects_C_targets_and_results_identical']
assert r['complete_stage_peak_bytes_before_receipt']<=r['budget'] and r['physical_target_HIA']=='HOLD'
print('PASS',len(d),'archive members; finite ordinary A64 user-emulated operation matrix')
