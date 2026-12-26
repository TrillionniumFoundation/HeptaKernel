#!/usr/bin/env python3
import pathlib as P,json,hashlib,tarfile,io,lzma
root=P.Path(__file__).resolve().parent
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
m=json.loads((root/'manifest.json').read_text());r=json.loads((root/'receipt.json').read_text());a=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')));assert ident(a)==m['archive']
with tarfile.open(fileobj=io.BytesIO(lzma.decompress(a))) as t:
 assert all(x.isfile() for x in t.getmembers());assert len(t.getmembers())==len(m['members']); members={x.name:t.extractfile(x).read() for x in t.getmembers()}
assert {k:ident(v) for k,v in members.items()}==m['members']
assert all(ident(members['cold_both/'+n+'.o'])==i for n,i in r['active_objects'].items());assert ident(members['cold_both/provider.so'])==r['provider'];assert ident(members['previous165_both.so'])==r['prior_active165_reconstructed_exact_both'];assert len(r['active_symbols'])==167 and len(r['active_objects'])==51;assert r['new_target_suites_in_linked_provider'].startswith('HOLD')
print('PASS',len(members),'physical link archive members; 167 joint symbols; new complete target suites HOLD')

tr=json.loads((root/'target-replay-receipt.json').read_bytes());assert tr['physical_link_receipt']==ident((root/'receipt.json').read_bytes()) and tr['joint_provider']==r['provider'] and tr['target_results']['mips64be-compat']['cases_per_joint_provider']==1346 and tr['physical_target_hia']=='HOLD'
print('PASS separate actual MIPS N64BE compat target replay receipt bound to same 167 provider; historical full HOLD')
