from pathlib import Path
import ast, hashlib, json, os, stat, sys
ROOT=Path("/tmp/heptakernel-jhash-words-native-8180-01")
def ident(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read(p):
 s=p.lstat();assert stat.S_ISREG(s.st_mode) and not p.is_symlink() and s.st_nlink==1
 b=p.read_bytes();a=p.lstat()
 assert (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)
 return b,s
raw,s=read(ROOT/"native-preflight.json")
assert ident(raw)=={"bytes":58886,"sha256":"1c9ceb4d8a4752ce82a48842445ad6bf0573f9ed3846ffcd9afa9962d0c105df","git_blob":"1bf0d251178e8901846b094668789a8e3a5ae8e7"} and stat.S_IMODE(s.st_mode)==384
r=json.loads(raw);assert r["status"]=="READONLY_PREFLIGHT_AND_CANONICAL_OBJECT_PASS" and r["subject_calls"]==0
rows=r["inventory_before_this_receipt"];seen=set()
for p,e in rows.items():
 b,t=read(Path(p));assert ident(b)=={k:e[k] for k in ("bytes","sha256","git_blob")} and stat.S_IMODE(t.st_mode)==e["mode"]
 key=(t.st_dev,t.st_ino);assert key not in seen;seen.add(key)
for label,root in r["charged_roots"].items():
 p=Path(root);assert p.is_dir() and p.resolve(strict=True)==p and not p.is_symlink()
 actual=set()
 for q in p.rglob("*"):
  st=q.lstat();assert not q.is_symlink()
  if stat.S_ISDIR(st.st_mode):continue
  assert stat.S_ISREG(st.st_mode);actual.add(str(q))
 expected={s for s in rows if Path(s).is_relative_to(p)}
 if label=="task":expected.add(str(ROOT/"native-preflight.json"))
 assert actual==expected,(label,actual^expected)
assert not (ROOT/"native-01").exists() and not (ROOT/"native-01").is_symlink()
a=ast.parse(read(ROOT/"native_once.py")[0]);b=ast.parse(read(ROOT/"inputs/original-jhash2-native.py")[0])
def definitions(t):
 return {n.name:ast.dump(n,include_attributes=False) for n in ast.walk(t) if isinstance(n,ast.FunctionDef)}
aa,bb=definitions(a),definitions(b)
names=["identity","regular","select","child_limits","invoke"]
assert all(aa[n]==bb[n] for n in names)
v=os.statvfs(ROOT);available=v.f_bavail*v.f_frsize;assert available>=r["reserved_output_bytes"]
assert sum(x["bytes"] for x in rows.values())+len(raw)+r["reserved_output_bytes"]<r["maximum"]
print(json.dumps({"schema":"heptakernel.jhash-words-root-current-read.v1","status":"PASS","files":len(rows),"plus_preflight_receipt":1,"physical_bytes":sum(x["bytes"] for x in rows.values())+len(raw),"available":available,"all_current_full_bytes_modes_and_exact_root_sets":True,"whole_original_execution_functions_AST_equal":names,"native_output_absent":True,"new_subject_calls":0},sort_keys=True))
