from pathlib import Path
import hashlib,json
old=Path('/tmp/heptakernel-crc32-8180-01/crc-compile-preflight.json').read_bytes()
new=Path('/tmp/heptakernel-bitreverse-8180-01/bitrev-compile-preflight.json').read_bytes()
def ident(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
a=json.loads(old)['qualification_inventory'];b=json.loads(new)['qualification_inventory']
assert set(a)==set(b) and len(a)==49
keys=('bytes','sha256','git_blob','mode','path','canonical_path')
checks=[]
for name in sorted(a):
 assert {k:a[name][k] for k in keys}=={k:b[name][k] for k in keys},name
 checks.append({'name':name,**{k:b[name][k] for k in keys}})
print(json.dumps({'schema':'heptakernel.bitrev-complete49-prior-custody-join.v1','status':'PASS','original_crc_preflight':ident(old),'current_bitrev_preflight':ident(new),'files':checks,'compared_files':len(checks),'compiler_calls':0},indent=2))
