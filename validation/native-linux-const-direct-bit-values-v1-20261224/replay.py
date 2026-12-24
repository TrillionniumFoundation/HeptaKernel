#!/usr/bin/env python3
"""Read-only archive identities; no actual object execution."""
import pathlib as P,json,tarfile,io,lzma,hashlib
root=P.Path(__file__).resolve().parent
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
m=json.loads((root/'manifest.json').read_bytes())
z=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')));assert ident(z)==m['archive']
with tarfile.open(fileobj=io.BytesIO(lzma.decompress(z))) as t:
 assert all(x.isfile() for x in t.getmembers());assert len(t.getmembers())==len(m['members'])
 data={n.name:t.extractfile(n).read() for n in t.getmembers()}
assert {k:ident(v) for k,v in data.items()}==m['members']
r=json.loads(data['receipt.json'])
assert data['receipt.json']==(root.parents[1]/'compatibility/linux-const-direct-bit-values-v1-local-receipt.json').read_bytes()
assert r['new_hia_exports']==0 and r['original_profile_rows']=={'lp64':256,'i386':96}
assert r['native_joint_provider']==ident(data['cold_a/provider.so'])
assert r['native_joint_objects']==[ident(data['cold_a/'+x+'.o']) for x in ('interval','interval128')]
for name,v in r['originals'].items():
 assert v['source']==ident(data[name+'.c']) and v['binary']==ident(data[name])
for name,v in r['actual_c_compile_rejections'].items():
 assert v['source']==ident(data[name+'.c']) and v['rc']!=0
assert r['adapter_invalid_value_refusals']==24
print('PASS',len(data),'archive members; direct public macro profiles; zero new HIA exports')
