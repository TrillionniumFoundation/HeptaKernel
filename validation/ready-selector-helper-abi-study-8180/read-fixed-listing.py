from pathlib import Path
import hashlib, json, re
root=Path('/tmp/heptakernel-8180-next-nine-stack-data-peer-01/inputs')
old=(root/'old-object.data').read_bytes()
new=(root/'new-object-1.data').read_bytes()
dis=(root/'old-disassembly.stdout').read_bytes()
def identity(data):
 return dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest())
assert identity(old)['git_blob']=='8bf6013c3dcbc8e5db53f79d1e816caa570f180c'
assert identity(new)['git_blob']=='ee8035b0ebab314f02a2bfa7f262f80721dd24bd'
assert identity(dis)['git_blob']=='7ff647b8a6260fb63f47725ada246aca29d72e99'
rows=[]
for line in dis.decode('ascii').splitlines():
 m=re.fullmatch(r'\s*([0-9a-f]+):\s*((?:[0-9a-f]{2}(?:\s+|$))+)(\S.*)?',line)
 if m and 70373<=int(m[1],16)<72371:
  raw=bytes.fromhex(m[2]);at=int(m[1],16)
  assert old[64+at:64+at+len(raw)]==new[64+at:64+at+len(raw)]==raw
  rows.append(dict(address=at,raw=raw.hex(),decoded=m[3],original_line=line))
assert len(rows)==328
cursor=70373
for row in rows:
 assert row['address']==cursor
 cursor+=len(bytes.fromhex(row['raw']))
assert cursor==72371
print(json.dumps(dict(mode='READ_ONLY_SOURCE_MACHINE_RESEARCH',old_object=identity(old),new_object=identity(new),old_disassembly=identity(dis),source_machine_interval=[70373,72371],whole_interval=identity(new[64+70373:64+72371]),instructions=len(rows),new_disassembler_calls=0,target_calls=0),sort_keys=True))
print('\n'.join(row['original_line'] for row in rows))
