import pathlib,stat,json,hashlib,os
ROOT="/tmp/heptakernel-0095-timeconv-native-profile-r2"
BASE={"path":"/tmp/heptakernel-0095-timeconv-native-profile-r2/preservation-tools/final-seal-r2.json","bytes":23878,"sha256":"7b6d792a957ab1e58d5eafba9ad837703993ec961dfa39ce492f150dcf4e6804","git_blob":"a5fe7f016b6d4be382a950b85340b17c94ebf57d","mode":384}
ADDITIONS=[{"path":"/tmp/heptakernel-0095-timeconv-native-profile-r2/captures/byte-pack/request.json","bytes":987,"sha256":"b7527300fcb1b25f4a2669d1924e1616d0c82bce4c671a97759610a03c053068","git_blob":"88fa21709a97a3a22a644f2d90b18f2b3a3ba52f","mode":384,"archive_path":"captures/first-byte-pack/request.json","kind":"operator-receipts"},{"path":"/tmp/heptakernel-0095-timeconv-native-profile-r2/captures/byte-pack/process.json","bytes":2939,"sha256":"5353ee59ffb793eb7197290114e097a75885f6982b727e6daac94e52e1aed46c","git_blob":"7e76c08193210e70e8e44b3d3718e0a09ed49ef6","mode":384,"archive_path":"captures/first-byte-pack/process.json","kind":"operator-receipts"},{"path":"/tmp/heptakernel-0095-timeconv-native-profile-r2/captures/byte-pack/stdout","bytes":0,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","git_blob":"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391","mode":420,"archive_path":"captures/first-byte-pack/stdout","kind":"operator-receipts"},{"path":"/tmp/heptakernel-0095-timeconv-native-profile-r2/captures/byte-pack/stderr","bytes":1871,"sha256":"f67ac6497c3b2bdf7fdf7c29f7f2425239d62d0e8bedc20299f3dffccb48c017","git_blob":"e137e133535fda541c11dde3bcb3598a50a3df6c","mode":420,"archive_path":"captures/first-byte-pack/stderr","kind":"operator-receipts"},{"path":"/tmp/heptakernel-0095-timeconv-native-profile-r2/requests/byte-pack.json","bytes":987,"sha256":"927963416fe03ea9a910eea22b5a72085ea2e79adaf1ea235824a086d58edf0d","git_blob":"d60122220a7c5d797f2a114b7c5ce3c54f0c2d8c","mode":384,"archive_path":"preparation/original-requests/first-byte-pack.json","kind":"operator-receipts"},{"path":"/tmp/heptakernel-0095-timeconv-native-profile-r2/preservation-tools/final-seal-r2.json","bytes":23878,"sha256":"7b6d792a957ab1e58d5eafba9ad837703993ec961dfa39ce492f150dcf4e6804","git_blob":"a5fe7f016b6d4be382a950b85340b17c94ebf57d","mode":384,"archive_path":"preparation/history/second-preservation-seal.json","kind":"source-history"},{"path":"/tmp/heptakernel-0095-timeconv-native-profile-r2/preservation-tools/packer-callback-history.json","bytes":77270,"sha256":"f083e86c804f983e2fa42703c9414a6793ca38d72f68d458bb0d1b7e847e6857","git_blob":"e8a495a970fc5e130b3a22d0cae2c44ba35e2688","mode":420,"archive_path":"preparation/preservation/packer-callback-history.json","kind":"source-history"},{"path":"/tmp/heptakernel-0095-timeconv-native-profile-r2/preservation-tools/packer-callback-review.json","bytes":1956,"sha256":"5d216354cc1020af81a5c204a556b2b3e24e32487ad5a56f71fd48594dfeb7f8","git_blob":"f0bf587724b4c0c63afc08a2e2e7b1200596a0e5","mode":420,"archive_path":"preparation/preservation/packer-callback-review.json","kind":"operator-receipts"},{"path":"/tmp/heptakernel-0095-timeconv-native-profile-r2/preservation-tools/first-seal-review.json","bytes":8936,"sha256":"2594c1906dde78581ea8061f09377624d7e39a3896f8fb55601567b7a9dd3c7a","git_blob":"3d68e132247edf0d807a7f1555b3bb4060daed77","mode":420,"archive_path":"preparation/preservation/first-seal-review.json","kind":"operator-receipts"}]
def read_identity(path):
 p=pathlib.Path(path)
 for q in [p,*p.parents]:
  s=q.lstat();assert stat.S_ISREG(s.st_mode) if q==p else stat.S_ISDIR(s.st_mode)
  assert q.name!='.git' and not q.name.startswith('.hepta-')
 s=p.lstat();b=p.read_bytes();a=p.lstat()
 assert (s.st_dev,s.st_ino,s.st_size,s.st_mode,s.st_mtime_ns)==(a.st_dev,a.st_ino,a.st_size,a.st_mode,a.st_mtime_ns)
 return b,{'path':str(p),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),'mode':stat.S_IMODE(s.st_mode)}
old,identity=read_identity(BASE['path']);assert identity==BASE
seal=json.loads(old);assert len(seal['extra_files'])==52
for row in ADDITIONS:
 _,actual=read_identity(row['path']);assert all(actual[k]==row[k] for k in actual)
 seal['extra_files'].append(row)
_,self_id=read_identity(str(pathlib.Path(__file__)))
seal['extra_files'].append(dict(self_id,archive_path='preparation/controllers/amend-seal-after-pack-failure.py',kind='operator-source'))
assert len(seal['extra_files'])==62 and len({r['archive_path'] for r in seal['extra_files']})==62
assert set(seal)=={'schema','campaign_root','input_manifest','preflight_report','terminal_reports','extra_files'}
output=ROOT+'/preservation-tools/final-seal-r3.json'
raw=(json.dumps(seal,sort_keys=True,indent=2)+'\n').encode()
fd=os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
_,saved=read_identity(output)
print(json.dumps({'status':'SEALED','seal':saved,'original_seal':BASE,'retained_failed_pack_captures':5,'extra_files':62,'extra_bytes':sum(r['bytes'] for r in seal['extra_files']),'terminal_pins_unchanged':True,'new_candidate_executions':0,'new_compilers':0,'new_decoders':0,'new_guests':0},sort_keys=True))
