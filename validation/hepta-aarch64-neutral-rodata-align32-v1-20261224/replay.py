#!/usr/bin/env python3
"""Verify exact archived neutral data emitter artifacts; no execution."""
import pathlib as P,hashlib,io,lzma,tarfile,json
root=P.Path(__file__).resolve().parent
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
m=json.loads((root/'manifest.json').read_bytes());z=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')))
assert ident(z)==m['archive']
with tarfile.open(fileobj=io.BytesIO(lzma.decompress(z))) as t:
 assert all(x.isfile() for x in t.getmembers()) and len(t.getmembers())==len(m['members'])
 d={x.name:t.extractfile(x).read() for x in t.getmembers()}
assert {k:ident(v) for k,v in d.items()}==m['members']
r=json.loads(d['receipt.json']);base=root.parents[1]
assert d['receipt.json']==(base/'compatibility/hepta-aarch64-neutral-rodata-align32-v1-local-receipt.json').read_bytes()
assert d['cold_a/emitter.core.json']==(base/'tests/fixtures/hia_a64_neutral_rodata_align32_v1/emitter.core.hepta').read_bytes()
assert r['source']==ident(d['cold_a/emitter.core.json'])
assert r['actual_two_cold_results']['emitter_object']==ident(d['cold_a/emitter.o'])
assert r['actual_two_cold_results']['producer']==json.loads(d['cold_a/producer.json'])
for opt,v in r['actual_two_cold_results']['drivers'].items():
 assert v['driver']['caller']==ident(d['cold_a/driver_'+opt+'.caller.o']) and v['driver']['binary']==ident(d['cold_a/driver_'+opt])
 for i,x in enumerate(v['captured_data_objects']):assert x['bytes']==ident(d[f'cold_a/neutral_{i}.o']) and x['rodata_flags']==2 and x['alignment']==32
for n,v in r['actual_two_cold_results']['consumers'].items():
 assert v['caller']==ident(d['cold_a/consumer_'+n+'.caller.o']) and v['binary']==ident(d['cold_a/consumer_'+n])
assert r['actual_two_cold_results']['wrong_expected']['artifact']['binary']==ident(d['cold_a/wrong_consumer'])
assert r['actual_external_A64_C_values_compared']==272 and r['actual_local_buffer_guard_calls']==36 and r['physical_target_hia']=='HOLD'
assert r['complete_peak_stage_bytes_before_receipt']<=r['budget'] and not r['prelink_changed']
print('PASS',len(d),'ordinary neutral A64 emitter data artifacts')
