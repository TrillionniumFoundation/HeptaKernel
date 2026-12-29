#!/usr/bin/env python3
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
assert d['receipt.json']==(base/'compatibility/hepta-aarch64-neutral-branch-interp-v1-local-receipt.json').read_bytes()
assert d['cold_a/core.json']==(base/'tests/fixtures/hia_a64_neutral_branch_interp_v1/interpreter.core.hepta').read_bytes()
q=r['current_A64_target_profile'];assert q['object']==ident(d['cold_a/core.o']) and r['source']==ident(d['cold_a/core.json'])
assert q['producer']==json.loads(d['cold_a/producer.json'])
for opt in ('O0','O2'):
 a=q[opt];assert a['artifact']['caller']==ident(d['cold_a/driver_'+opt+'.caller.o']) and a['artifact']['binary']==ident(d['cold_a/driver_'+opt]);assert a['transcript']['sha256']==r['reference_transcript_sha256']
assert q['wrong_expected']['artifact']['binary']==ident(d['cold_a/wrong'])
assert r['actual_A64_HIA_and_C_differential_calls']==459596 and r['actual_no_write_guards']==328 and r['actual_unselected_tag_refusals']==128 and r['physical_target_HIA']=='HOLD'
assert r['complete_peak_bytes_including_transient_transcript']<=r['budget']
print('PASS',len(d),'anonymous A64 interpreter evidence members')
