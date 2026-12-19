#!/usr/bin/env python3
# New standard-library materialization and AST-only preparation. No method import or call.
import os,stat,hashlib,json,ast
from pathlib import Path
BASE=Path("/tmp/heptakernel-8180-f10-saved-review-k-01")
FIXED=json.loads(r'''{"checker":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/checker.data","bytes":74780,"sha256":"5764ddf51d0dd5f6e9c57d5d2b2967726175c818de6292f60d45d311cfb9c9bc","git_blob":"37cd97823d1d4e97f0741ccd97cab296f1ccb781"},"source":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/source.data","bytes":85613,"sha256":"60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5","git_blob":"d4de068775008199b30699cd89f756220d5b8f6a"},"object":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/object.data","bytes":73120,"sha256":"8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469","git_blob":"ee8035b0ebab314f02a2bfa7f262f80721dd24bd"},"stderr":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/stderr.data","bytes":0,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","git_blob":"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"},"decoder":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/decoder.data","bytes":1528942,"sha256":"210ce174a33485a8f7f8e65516a07113484e41212cdc414d7e30fc384924537f","git_blob":"9ae015fd96a3c5c2d32047afc89cd28135b1e7f1"},"decoder_source":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/decoder_source.data","bytes":60024,"sha256":"bc76e5e6dd4c61c8c92de90204fcd86b2217692fd2dce3ca3e2f18c3098fc555","git_blob":"de1e97e3b1fa99728483579e36dfa94a46f70405"},"decoder_execution":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/decoder_execution.data","bytes":28789,"sha256":"b3437f3a0b5974dd271535b63d97bba4f786a7d101d9a6f1fd1ffce8bba657aa","git_blob":"3878f8d5d641ad98865347a889b92051b4ac7a09"},"decoder_recipe":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/decoder_recipe.data","bytes":4262,"sha256":"27ec1f684c18ecb415d1309786845d77ce5416e672fee55adedae14f836837f8","git_blob":"c921d384030cb498d2106822a10be089ebb90ae7"},"decoder_stdout":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/decoder_stdout.data","bytes":1245,"sha256":"cbb98ad28bdb0044bd37c5f2a8ca54f9b975d13083b3ecd189f904715d88441a","git_blob":"b171b7457fe7ffbf4b18f2c2eac5fa4e2db4c450"},"interface":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/interface.data","bytes":31955,"sha256":"a2ae1fb6de566995433d08f563bce27eae9dddf60c8b076fd895fd268db02773","git_blob":"f51e127a110f980abeb05691dde0e866ef9564ed"},"interface_source":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/interface_source.data","bytes":36001,"sha256":"0a7585bfb5c96463c8951c573db127823ad83212c5a56402432d2c95e8fea9ba","git_blob":"5492dfa1468c1cad576922962cb775b2b5c219cc"},"interface_execution":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/interface_execution.data","bytes":9835,"sha256":"5a70ab2d11e23501d357789f6ee8c46a5e303d048fbca05d8928265fa088934d","git_blob":"e9fc898f05866517bfc75cc9b76b34724a1ab38e"},"interface_recipe":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/interface_recipe.data","bytes":4927,"sha256":"15373486dd4f50e78526217f9b63f7e2dbc54c549c8e9fa1138c69a96c717cb2","git_blob":"5fabe314616d5c2338aea9678c067b3a86b67804"},"interface_wrapper":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/interface_wrapper.data","bytes":3742,"sha256":"562a7c47de649835bb07d0adddbe38b8a254b882b84c4a35515ccc07d8d23067","git_blob":"a076b1373c9db403f3692f6e17164519073893c6"},"interface_hash_factory":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/interface_hash_factory.data","bytes":2849,"sha256":"fd59e970cf8f8516c51029f33f62cc8e90d1448a05d199b178dfe0b2323d27f0","git_blob":"be80d42aa70ef12760e0212611b91dd52d698299"},"helper_relation":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/helper_relation.data","bytes":1449511,"sha256":"c3b28cada7eabeefe9b39441064987e37681c09dec1a6e912be7923629a0f12e","git_blob":"3936f807a7b4217057fb47cd8006eef3a29215f6"},"helper_source":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/helper_source.data","bytes":51446,"sha256":"73922c79b397bb0d5f2517401364eb5dce5243c51ee5e109920bcd1cd06b87d4","git_blob":"d97d78b9836e50188774209b9b6ef3957c18847e"},"helper_observer":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/helper_observer.data","bytes":7871,"sha256":"6caa7d619b1b4b198650dced70bd4a9b22d35b4f8226ebea79cc9dfc1e973853","git_blob":"0817112bbe58f414c63e306022aaa8bb86254ea9"},"helper_execution":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/helper_execution.data","bytes":8985,"sha256":"b128695ea9b59de0d07e8ce8ac4e6adcac3537e81a7b2cac75b29f9bcffb9420","git_blob":"cf9fac7904fca5dc6b6f699a2ff9001b709271a6"},"helper_stdout":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/helper_stdout.data","bytes":358,"sha256":"21e1b24899c1d5123e036ac83b49a3fe995ded76d690ae6cfee0e983d36b655a","git_blob":"12f2581f6816023088a927e542bebebda200585f"},"observer":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/observer.data","bytes":29926,"sha256":"0f3eb6149a6d6d51c0f4d7aaacaad03eaeddcbb6ac0e994e860effc0dc7437b0","git_blob":"0e1053963dc6b99549c735e322eee479c5d25c4f"},"proof":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/proof.data","bytes":2190873,"sha256":"f3c5956897e2da74f895316d47ce393318d19430fdcca6bb8ffa73af04d70fbd","git_blob":"8b67b188c344d4a6572eb441cfb07a5f1f3decd4"},"original":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/original.data","bytes":43365,"sha256":"8ae942a6066a34aa4b94400e8e1febfcffce914d6e1dc865b4b82f3b14771bc0","git_blob":"e9aa493f645c8700c59e1aaf7a68be9b3727982e"},"recipe":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/recipe.data","bytes":17864,"sha256":"0b69bdd00ea954f1fe6e9b93795dd02e201e5b8ce5d5519d98db451dc53592a8","git_blob":"fd057e289fa60d88500c16256dc0e60054acabd0"},"stdout":{"path":"/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/stdout.data","bytes":488,"sha256":"45fe8471591f96a0ebadc35161218719c9a7db621878cb457e5c257f515a0bb7","git_blob":"e2d4f113e9bb0d203d9bc24ed50b67d6a236b762"}}''')
ORIGINS=json.loads(r'''{"checker":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/prove-f10-full-caller.mjs","source":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/stack-source.hepta","object":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/stack-object.data","stderr":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/empty.stderr","decoder":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoded-report.json","decoder_source":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoder-source.py.txt","decoder_execution":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoder-original-execution.json","decoder_recipe":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoder-frozen-recipe.json","decoder_stdout":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoder.stdout","interface":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-result.json","interface_source":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-source.js.txt","interface_execution":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-original.json","interface_recipe":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-recipe.json","interface_wrapper":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-wrapper.js.txt","interface_hash_factory":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-hash-factory.js.txt","helper_relation":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-block-relation.json","helper_source":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-proof-source.mjs.txt","helper_observer":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-observer-source.mjs.txt","helper_execution":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-original-executions.json","helper_stdout":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-proof.stdout","observer":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/observe-f10-full-caller.mjs","proof":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/data-01/f10-full-caller-proof-result.json","original":"/tmp/heptakernel-8180-f10-full-caller-custody-r-01/control/original-execution.json","recipe":"/tmp/heptakernel-8180-f10-full-caller-custody-r-01/control/first-data-recipe.json","stdout":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/proof-01.stdout"}''')
SOURCE=json.loads(r'''{"bytes":121808,"sha256":"54709a4ce4fc3292913a6378b3c009e76c623253982a35ad5f3aa93d418fde49","git_blob":"142acfd6e2a1c250bf257001e36a058580bb7137"}''')
def ident(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def sd(s):
 return {k:str(getattr(s,"st_"+k)) for k in ("dev","ino","mode","size","mtime_ns","ctime_ns")}
def read(p,expected):
 p=Path(p)
 for parent in reversed(p.parents):
  s=parent.lstat();assert stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode)
 a=p.lstat();assert stat.S_ISREG(a.st_mode) and not stat.S_ISLNK(a.st_mode) and a.st_size==expected["bytes"]<=4194304
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  assert sd(os.fstat(fd))==sd(a)
  raw=b""
  while len(raw)<a.st_size:
   b=os.read(fd,min(65536,a.st_size-len(raw)));assert b;raw+=b
  assert not os.read(fd,1)
  z=os.fstat(fd);assert sd(a)==sd(z)==sd(p.lstat())
 finally:os.close(fd)
 assert ident(raw)==expected
 return raw,{"path":str(p),**ident(raw),"stat":sd(z)}
def write(p,raw):
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  pos=0
  while pos<len(raw):
   n=os.write(fd,raw[pos:]);assert n>0;pos+=n
  os.fsync(fd)
 finally:os.close(fd)
 return read(p,ident(raw))[1]
def tri(x):return {k:x[k] for k in ("bytes","sha256","git_blob")}
os.umask(0o077)
assert BASE.is_dir() and not BASE.is_symlink()
source_path=BASE/"read_f10_full_caller_saved.py"
raw,saved=read(source_path,SOURCE)
source_original_mode=stat.S_IMODE(source_path.stat().st_mode)
assert source_original_mode==0o644
os.chmod(BASE,0o700);os.chmod(source_path,0o600)
raw,source_before=read(source_path,SOURCE)
tree=ast.parse(raw.decode("ascii"),filename=str(source_path))
defs=[n.name for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))]
assert len(defs)==51 and len(set(defs))==51
imports=[]
for n in ast.walk(tree):
 if isinstance(n,(ast.Import,ast.ImportFrom)):
  imports.extend(a.name for a in n.names) if isinstance(n,ast.Import) else imports.append(n.module)
assert set(imports)=={"argparse","hashlib","json","os","pathlib","re","resource","signal","stat","struct","sys","time","traceback","decimal"}
for n in ast.walk(tree):
 if isinstance(n,ast.Call) and isinstance(n.func,ast.Name):assert n.func.id not in {"eval","exec","compile","__import__"}
assign={n.targets[0].id:n.value for n in tree.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)}
assert json.loads(assign["FIXED"].args[0].value)==FIXED
assert len(FIXED)==25 and set(FIXED)==set(ORIGINS) and sum(x["bytes"] for x in FIXED.values())==5746771
inputs=BASE/"inputs";inputs.mkdir(mode=0o700)
rows={}
for role,pin in FIXED.items():
 data,before=read(ORIGINS[role],tri(pin));target=Path(pin["path"])
 assert target==inputs/(role+".data") and not target.exists()
 copied=write(target,data)
 again,after=read(ORIGINS[role],tri(pin))
 assert before==after and again==data and stat.S_IMODE(target.stat().st_mode)==0o600
 rows[role]={"original_before":before,"original_after":after,"new_copy":copied,"unchanged_original":True,"whole_copy_equal":True}
assert sorted(p.name for p in inputs.iterdir())==sorted(role+".data" for role in FIXED)
final={}
for role,pin in FIXED.items():
 data,rec=read(pin["path"],tri(pin))
 assert rec==rows[role]["new_copy"];final[role]=rec
_,source_after=read(source_path,SOURCE);assert source_before==source_after
fresh=[BASE/"data-01",BASE/"reader-01.stdout",BASE/"reader-01.stderr"]
assert all(not p.exists() for p in fresh)
report={"schema":"heptakernel.f10-independent-reader-static-preparation.v1","status":"WHOLE_25_INPUT_COPIES_AND_SOURCE_AST_ONLY_PREPARED",
 "source":SOURCE,"source_original_new_file_mode":oct(source_original_mode),"source_final_mode":"0o600",
 "source_before":source_before,"source_after":source_after,"source_unchanged":True,
 "top_level_definitions":defs,"static_imports":sorted(set(imports)),
 "fixed_inputs":FIXED,"whole_original_copy_receipts":rows,"final_whole_readbacks":final,
 "source_and_input_count":26,"source_and_input_bytes":5746771+SOURCE["bytes"],
 "three_fresh_outputs":[str(p) for p in fresh],"new_reader_calls":0,"old_author_decoder_or_target_calls":0}
encoded=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode("ascii")
out=BASE/"static-preparation-01.json";write(out,encoded)
print(encoded.decode("ascii"),end="")
