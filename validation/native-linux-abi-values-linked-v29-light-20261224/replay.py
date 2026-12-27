#!/usr/bin/env python3
"""Metadata-only exact archive verification; does not execute old or new objects."""
import pathlib as P,json,hashlib,tarfile,io,lzma
root=P.Path(__file__).resolve().parent
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
m=json.loads((root/'manifest.json').read_bytes());r=json.loads((root/'receipt.json').read_bytes())
a=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')));assert ident(a)==m['archive']
with tarfile.open(fileobj=io.BytesIO(lzma.decompress(a))) as t:
 assert all(x.isfile() for x in t.getmembers());assert len(t.getmembers())==len(m['members'])
 members={x.name:t.extractfile(x).read() for x in t.getmembers()}
assert {k:ident(v) for k,v in members.items()}==m['members']
assert len(r['active_symbols'])==len(set(r['active_symbols']))==173 and len(r['active_objects'])==54
assert all(ident(members['cold_both/'+n+'.o'])==i for n,i in r['active_objects'].items())
assert ident(members['cold_both/provider.so'])==r['provider']
assert ident(members['previous170_both.so'])==r['prior_active170_reconstructed_exact_both']
assert ident(members['linux_elf_macro_values_v1/receipt.json'])==r['new_suite']['receipt']
assert json.loads(members['negative_controls/receipt.json'])==r['negative_controls']
for archive in (r['negative_archive'],r['new_suite']['new_archive']):
 assert len(archive['archives'])==archive['members']
 for part in archive['archives']:
  b=members['parts/'+part['name']];assert ident(b)==part['identity']
  with tarfile.open(fileobj=io.BytesIO(b),mode='r:gz') as t:
   assert len(t.getmembers())==1 and t.getmembers()[0].isfile()
   assert t.getnames()==[part['member']]
   assert ident(t.extractfile(part['member']).read())==part['member_identity']
assert r['new_suite']['actual_joint_indices']==[0,1] and r['new_suite']['normalized_only_provider']
assert r['new_suite']['cases_each_provider']=={'st':256,'r32':1127,'r64':1191}
assert r['previous_anonymous_layout_smoke']=={'calls':24,'guards':24}
assert r['full_current_173_historical_replay']=='HOLD' and r['physical_target_hia']=='HOLD'
print('PASS',len(members),'archive members; 173 unique joint symbols, 54 exact objects; historical full/physical target HIA HOLD')
