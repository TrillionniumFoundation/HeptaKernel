import pathlib,stat,json,hashlib,os
ROOT="/tmp/heptakernel-0095-timeconv-native-profile-r2"
BASE={"path":"/tmp/heptakernel-0095-timeconv-native-profile-r2/preservation-tools/final-seal.json","bytes":22219,"sha256":"c750f317a446356c6cad5830def1f36c631aefd81e1c1eaff63404da4337797b","git_blob":"6b47cc4eca28f4c97f74d4276829ac1990234888","mode":384}
ADDITIONS=[{"bytes":317461,"git_blob":"78ba84b4e6062786a53ee15902ac10193cd3af81","sha256":"ee9b8f5b8cc79fda88f0694a434a8d5582d1eed2a41bb36dd37be27854363df8","path":"/tmp/heptakernel-0095-timeconv-native-profile-r2/preservation-tools/original-native-source-history.json","mode":420,"archive_path":"preparation/history/original-native-source-history.json","kind":"source-history"},{"bytes":332434,"git_blob":"e081593f5acd2e8d61b88ada68a6571a039937a3","sha256":"0c87e9db4e8bbec6f45fc2abf7cf4c6a0cd227d231ae871d2efb0f89a2164f5e","path":"/tmp/heptakernel-0095-timeconv-native-profile-r2/preservation-tools/original-31-source-history.json","mode":420,"archive_path":"preparation/history/original-31-source-history.json","kind":"source-history"},{"path":"/tmp/heptakernel-0095-timeconv-native-profile-r2/preservation-tools/final-seal.json","bytes":22219,"sha256":"c750f317a446356c6cad5830def1f36c631aefd81e1c1eaff63404da4337797b","git_blob":"6b47cc4eca28f4c97f74d4276829ac1990234888","mode":384,"archive_path":"preparation/history/first-preservation-seal.json","kind":"source-history"}]
def read_identity(path):
 p=pathlib.Path(path)
 for q in [p,*p.parents]:
  s=q.lstat();assert stat.S_ISREG(s.st_mode) if q==p else stat.S_ISDIR(s.st_mode)
  assert q.name!='.git' and not q.name.startswith('.hepta-')
 s=p.lstat();b=p.read_bytes();a=p.lstat()
 assert (s.st_dev,s.st_ino,s.st_size,s.st_mode,s.st_mtime_ns)==(a.st_dev,a.st_ino,a.st_size,a.st_mode,a.st_mtime_ns)
 return b,{'path':str(p),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),'mode':stat.S_IMODE(s.st_mode)}
old,identity=read_identity(BASE['path']);assert identity==BASE
seal=json.loads(old);assert len(seal['extra_files'])==48
for row in ADDITIONS:
 _,actual=read_identity(row['path']);assert all(actual[k]==row[k] for k in actual)
 seal['extra_files'].append(row)
_,self_id=read_identity(str(pathlib.Path(__file__)))
seal['extra_files'].append(dict(self_id,archive_path='preparation/controllers/amend-seal.py',kind='operator-source'))
assert len(seal['extra_files'])==52 and len({r['archive_path'] for r in seal['extra_files']})==52
assert set(seal)=={'schema','campaign_root','input_manifest','preflight_report','terminal_reports','extra_files'}
output=ROOT+'/preservation-tools/final-seal-r2.json'
raw=(json.dumps(seal,sort_keys=True,indent=2)+'\n').encode()
fd=os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
_,saved=read_identity(output)
print(json.dumps({'status':'SEALED','seal':saved,'original_seal':BASE,'added_history_bundles':2,'extra_files':52,'extra_bytes':sum(r['bytes'] for r in seal['extra_files']),'terminal_pins_unchanged':True,'new_candidate_executions':0,'new_compilers':0,'new_decoders':0,'new_guests':0},sort_keys=True))
