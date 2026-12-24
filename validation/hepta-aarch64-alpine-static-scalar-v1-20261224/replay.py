#!/usr/bin/env python3
"""Archive identities only; authenticated emulator execution is a separate test."""
import pathlib as P,json,hashlib,tarfile,io,lzma
root=P.Path(__file__).resolve().parent
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
m=json.loads((root/'manifest.json').read_bytes());z=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')))
assert ident(z)==m['archive']
with tarfile.open(fileobj=io.BytesIO(lzma.decompress(z))) as t:
 assert len(t.getmembers())==len(m['members']) and all(x.isfile() for x in t.getmembers())
 data={n.name:t.extractfile(n).read() for n in t.getmembers()}
assert {k:ident(v) for k,v in data.items()}==m['members']
r=json.loads(data['receipt.json']);initial=json.loads(data['initial-preexecution-receipt.json'])
base=root.parents[1]/'compatibility'
assert data['receipt.json']==(base/'hepta-aarch64-alpine-static-scalar-v1-local-receipt.json').read_bytes()
assert data['initial-preexecution-receipt.json']==(base/'hepta-aarch64-alpine-initial-probe-receipt.json').read_bytes()
assert not initial['candidate_executed'] and initial['actual_tool_sha256']==r['signed_package']['binary']['sha256']
assert r['same_current_direct_a64_object']==ident(data['core.o'])
assert r['negative_C_source']==ident(data['negative.c']) and r['negative_C_object']==ident(data['negative.o'])
for label,name,rc in (('O0','target_O0',0),('O2','target_O2',0),('wrong_HIA_expected','target_negative',3)):
 x=r['actual_qemu_execution_profiles'][label];assert x['binary']==ident(data[name]) and x['exit']==rc
assert r['ELF_interpreter'] is None and r['DT_NEEDED']==[] and r['complete_emulator_runtime_tool_files']==1
assert r['complete_execution_stage_peak_bytes_before_receipt']<=r['budget'] and r['previous_pinned_static_and_dynamic_qemu_HOLD_unchanged']
assert r['two_fresh_process_replays_identical'] and r['physical_target_HIA']=='HOLD'
print('PASS',len(data),'artifact identities; independent signed Alpine scalar user-emulation receipt')
