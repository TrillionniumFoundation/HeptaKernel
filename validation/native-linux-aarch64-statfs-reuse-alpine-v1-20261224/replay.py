#!/usr/bin/env python3
"""Verify exact saved original C target artifacts, without executing them."""
import pathlib as P,hashlib,io,tarfile,lzma,json
root=P.Path(__file__).resolve().parent
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
m=json.loads((root/'manifest.json').read_bytes());z=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')))
assert ident(z)==m['archive']
with tarfile.open(fileobj=io.BytesIO(lzma.decompress(z))) as t:
 assert all(x.isfile() for x in t.getmembers()) and len(t.getmembers())==len(m['members'])
 data={x.name:t.extractfile(x).read() for x in t.getmembers()}
assert {k:ident(v) for k,v in data.items()}==m['members']
r=json.loads(data['receipt.json'])
assert data['receipt.json']==(root.parents[1]/'compatibility/linux-aarch64-statfs-reuse-alpine-v1-local-receipt.json').read_bytes()
assert ident(data['layout-dependencies.json'])['sha256']==r['layout_dependencies_sha256']
for k,v in r['original_target_replay']['restored_exact_header_map'].items():
 assert ident(data['cold_both/header_export/include/'+k])==v
for name,v in r['original_target_replay']['originals'].items():
 assert ident(data['cold_both/'+name+'.o'])==v['caller'] and ident(data['cold_both/'+name])==v['binary']
 assert ident(data['cold_both/original.c'])==v['source']
for name,v in r['original_target_replay']['fixtures'].items():
 assert ident(data['cold_both/'+name+'.bin'])==v['payload'] and ident(data['cold_both/'+name+'.S'])==v['assembly']
 assert ident(data['cold_both/'+name+'_data.o'])==v['target_data_object']
assert r['full_original_rows']==673 and r['original_target_replay']['originals']['O2_negative']['rc']==2
assert r['cases_each_x64_provider']==1346 and r['guards']==24 and r['raw_spare_or_padding_nonzero']==557
assert r['two_cold_C_original_results_exact'] and r['old_exact_qemu_budget_HOLD_unchanged'] and r['physical_target_hia']=='HOLD'
print('PASS',len(data),'original target artifacts; independent AArch64 supplied raw120 C witness')
