#!/usr/bin/env python3
"""Actual exact ordinary 221-entry C fixture on either cold-link order."""
import pathlib,hashlib,json,sys,tempfile,shutil
P=pathlib.Path;here=P(__file__).resolve().parent;repo=here.parent.parent
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
rawlock=(here/'source-lock.json').read_bytes();assert blob(rawlock)=='7df6aa78760fff55ac971f3cd4162e76c83cf55e';lock=json.loads(rawlock)
orig=repo/'validation/native-linux-math-pack-c-abi-all-v15-20261224/run.py';raw=orig.read_bytes();assert blob(raw)=='d33c80902e779ea44d509f8339c2a27978312933'
pack=P(sys.argv[1]).resolve();order=sys.argv[2];assert order in ('forward','reverse')
lib=pack/('ordinary_math_v15.so' if order=='forward' else 'reverse.so')
expected=lock[order+'_sha256'];assert hashlib.sha256(lib.read_bytes()).hexdigest()==expected
s=raw.decode().replace('6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8',expected).replace('5411cd35f02a2e586762c72bd747b465366c5c4b7135ca873d7c5019eab292b6',lock['catalog_sha256'])
with tempfile.TemporaryDirectory() as tmp:
 p=P(tmp);shutil.copyfile(lib,p/'ordinary_math_v15.so')
 for n in ('catalog.json','ordinary_math_v15.h'):shutil.copyfile(pack/n,p/n)
 sys.argv=[sys.argv[0],str(p),str(repo/'validation/native-linux-math-pack-all-exports-v15-20261224/receipt.json')]
 exec(compile(s,str(orig),'exec'))
