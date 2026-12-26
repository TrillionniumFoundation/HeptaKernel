#!/usr/bin/env python3
"""Original 221-export C fixture on alternate pack; no relocated expectation."""
import pathlib,hashlib,json
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
orig=root/'validation/native-linux-math-pack-c-abi-all-v15-20261224/run.py'
raw=orig.read_bytes()
assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='d33c80902e779ea44d509f8339c2a27978312933'
r=json.loads((here/'build.json').read_bytes())
s=raw.decode().replace('6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8',r['library_sha256']).replace('5411cd35f02a2e586762c72bd747b465366c5c4b7135ca873d7c5019eab292b6',r['catalog_sha256'])
exec(compile(s,str(orig),'exec'))
