from pathlib import Path
import hashlib,json,stat
ROOT=Path("/tmp/heptakernel-jhash2-native-8180-01")
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read(path):
 s=path.lstat()
 assert stat.S_ISREG(s.st_mode) and not path.is_symlink() and s.st_nlink==1
 raw=path.read_bytes();a=path.lstat()
 assert (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)
 return raw,{**identity(raw),"mode":stat.S_IMODE(s.st_mode),"path":str(path)}
raw,receipt=read(ROOT/"native-preflight.json")
assert identity(raw)=={"bytes":59093,"sha256":"771473c039388c928e86ff66c5be623c9389de4fb81b05c1632cbf2a8bd2ca7f","git_blob":"be7c43b3fe1eaa986330e6d46eb01b3c28ad47a0"}
p=json.loads(raw);wanted=p["inventory_before_this_receipt"]
assert len(wanted)==130
for path,expected in wanted.items():
 assert read(Path(path))[1]==expected,path
assert sum(r["bytes"] for r in wanted.values())==p["physical_bytes"]==61173023
request_raw,_=read(ROOT/"native-request.json")
assert identity(request_raw)=={"bytes":43126,"sha256":"9bd7552db11e31e198fe61dc4e033db66e47881aa87da1455c778ec8fb5c8d86","git_blob":"821eaa9e2046b09b621d31e46aadef0c49f3452c"}
rq=json.loads(request_raw)
for expected in rq["host_executables_and_helpers"]:
 assert str(Path(expected["requested"]).resolve(strict=True))==expected["path"]
for root_s in p["charged_roots"].values():
 root=Path(root_s);assert root.resolve(strict=True)==root
 current=set()
 for path in root.rglob("*"):
  assert not path.is_symlink()
  if path.is_dir():continue
  assert path.is_file();current.add(str(path))
 expected={x for x in wanted if Path(x).is_relative_to(root)}
 if root==ROOT:expected.add(str(ROOT/"native-preflight.json"))
 assert current==expected,(root,current^expected)
assert not (ROOT/"native-01").exists() and not (ROOT/"native-01").is_symlink()
assert read(ROOT/"native_once.py")[1]["git_blob"]=="e279c7da0e7c4291471cf2795b921e4c1e48b586"
assert read(ROOT/"native-preflight.py")[1]["git_blob"]=="2f69824e53f16987f4136df29a1332248331cdc9"
physical=p["physical_bytes"]+len(raw)
assert physical==61232116 and physical+rq["output_reserve_bytes"]==124146676<rq["whole_physical_budget_bytes"]
print(json.dumps({"schema":"heptakernel.root-jhash2-native-current-read.v1","status":"PASS","original_preflight":identity(raw),"request":identity(request_raw),"all_original_inventory_files":130,"preflight_receipt_checked":True,"charged_root_sets_exact":True,"all_six_tools_and_two_helpers_resolve_and_match":True,"all_whole_file_bytes_modes_checked":True,"native_output_absent":True,"physical":physical,"reserve":rq["output_reserve_bytes"],"total":physical+rq["output_reserve_bytes"],"maximum":rq["whole_physical_budget_bytes"],"subject_invocations":0},sort_keys=True))
