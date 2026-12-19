# SPDX-License-Identifier: MIT
"""Fresh data copies and AST parse only. Never import or call reviewer or author code."""
import ast, hashlib, json, os, stat
from pathlib import Path
ROOT=Path("/tmp/heptakernel-8180-f12-composition-peer-l-01")
SOURCES=json.loads(r'''{
  "pre": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/pre.json",
  "pre_execution": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/pre_execution.json",
  "boundary": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/boundary.json",
  "boundary_execution": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/boundary_execution.json",
  "sixshift": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/sixshift.json",
  "sixshift_execution": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/sixshift_execution.json",
  "sixshift_guards": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/sixshift_guards.json",
  "source": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/source.hepta",
  "object": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/object.data",
  "prefix": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/prefix.json",
  "suffix": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/suffix.json",
  "pre_checker": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/pre_checker.txt",
  "pre_observer": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/pre_observer.txt",
  "boundary_source": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/boundary_source.txt",
  "sixshift_source": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/sixshift_source.txt",
  "sixshift_paper": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/sixshift_paper.txt",
  "tail": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/tail.json",
  "tail_execution": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/tail_execution.json",
  "tail_source": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/tail_source.txt",
  "primitive": "/tmp/heptakernel-8180-f12-composition-k-01/inputs/primitive.json",
  "packet:README.md": "/tmp/heptakernel-8180-f12-composition-peer-l-01/incoming/README.md",
  "packet:executed-source.py.txt": "/tmp/heptakernel-8180-f12-composition-k-01/join_ready_f12_conditional_composition_v2.py",
  "packet:frozen-recipe.json": "/tmp/heptakernel-8180-f12-composition-k-01/frozen-revised-recipe.json",
  "packet:conditional-composition-report.json": "/tmp/heptakernel-8180-f12-composition-k-01/data-02/conditional-composition-report.json",
  "packet:original-execution.json": "/tmp/heptakernel-8180-f12-composition-peer-l-01/incoming/original-execution.json",
  "packet:original.stdout": "/tmp/heptakernel-8180-f12-composition-k-01/data-02.stdout",
  "packet:original.stderr": "/tmp/heptakernel-8180-f12-composition-k-01/data-02.stderr",
  "packet:retain-original-data.py.txt": "/tmp/heptakernel-8180-f12-composition-k-01/retain_v2_original_data.py",
  "packet:custody-report.json": "/tmp/heptakernel-8180-f12-composition-k-01/actual-retention-02/custody-report.json",
  "packet:retention.stdout": "/tmp/heptakernel-8180-f12-composition-k-01/retention-02.stdout",
  "packet:retention.stderr": "/tmp/heptakernel-8180-f12-composition-k-01/retention-02.stderr",
  "packet:originals.tar.gz.base64.part0001": "/tmp/heptakernel-8180-f12-composition-k-01/actual-retention-02/originals.tar.gz.base64.part0001",
  "packet:originals.tar.gz.base64.part0002": "/tmp/heptakernel-8180-f12-composition-k-01/actual-retention-02/originals.tar.gz.base64.part0002",
  "packet:archive-remote-readback.json": "/tmp/heptakernel-8180-f12-composition-peer-l-01/incoming/archive-remote-readback.json",
  "actual_READY": "/tmp/heptakernel-8180-f12-composition-peer-l-01/incoming/READY.json",
  "prior_v1_original": "/tmp/heptakernel-8180-f12-composition-peer-l-01/incoming/prior-v1-original.json"
}''')
METHOD=json.loads(r'''{"bytes":75991,"sha256":"2f8dfea8a9bd05e972a14ccbcf8d986d4c72fcfaa52ab605ca234640a70f3632","git_blob":"2e5911bc329f9e4fb5189aff4e094888f003c655"}''')
RECIPE=json.loads(r'''{"bytes":17298,"sha256":"13a6f56e2bcc1d894ddd58185d6605de374a573de730f7a10fcc26689c861e47","git_blob":"ea621edac99b77edf95edb06bb8b6b25bb08bc14"}''')
def ident(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def need(x,m):
 if not x: raise ValueError(m)
def read(path,pin):
 for p in (path,*path.parents): need(not p.is_symlink(),"symlink")
 a=os.lstat(path);need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size==pin["bytes"] and a.st_size<=8388608,"regular exact data")
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  b=os.fstat(fd);raw=b""
  while len(raw)<=a.st_size:
   v=os.read(fd,min(65536,a.st_size+1-len(raw)))
   if not v:break
   raw+=v
  c=os.fstat(fd)
 finally:os.close(fd)
 d=os.lstat(path)
 fields=("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns")
 need(len({tuple(getattr(x,k) for k in fields) for x in (a,b,c,d)})==1,"stable read")
 need(ident(raw)=={k:pin[k] for k in ("bytes","sha256","git_blob")},"whole identity")
 return raw
def put(path,raw):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  off=0
  while off<len(raw):
   n=os.write(fd,raw[off:]);need(n>0,"write");off+=n
  os.fsync(fd)
 finally:os.close(fd)
 need(read(path,ident(raw))==raw,"copy readback")
os.chmod(ROOT,0o700)
need((ROOT/"incoming").is_dir() and not (ROOT/"incoming").is_symlink(),"own incoming")
os.chmod(ROOT/"incoming",0o700)
for name in ("review-f12-saved-data.py","frozen-recipe.json"):
 os.chmod(ROOT/name,0o600)
for p in (ROOT/"incoming").iterdir():
 need(p.is_file() and not p.is_symlink(),"own staged text")
 os.chmod(p,0o600)
src=read(ROOT/"review-f12-saved-data.py",METHOD)
recipe_raw=read(ROOT/"frozen-recipe.json",RECIPE)
recipe=json.loads(recipe_raw)
ast.parse(src,filename=str(ROOT/"review-f12-saved-data.py"),mode="exec")
need(len(recipe["inputs"])==36 and sum(x["bytes"] for x in recipe["inputs"])==9244108,"inventory")
for p in (ROOT/"data-01",ROOT/"review-01.stdout",ROOT/"review-01.stderr",ROOT/"preparation-report.json"):
 need(not os.path.lexists(p),"fresh review paths")
rows=recipe["inputs"]
need({x["role"] for x in rows}==set(SOURCES),"exact all sources")
raw={x["role"]:read(Path(SOURCES[x["role"]]),x) for x in rows}
for directory in ("inputs","packet","history"):
 os.mkdir(ROOT/directory,0o700)
for x in rows:
 put(Path(x["path"]),raw[x["role"]])
after=[]
for x in rows:
 role=x["role"]
 need(read(Path(SOURCES[role]),x)==raw[role],"original whole postread")
 need(read(Path(x["path"]),x)==raw[role],"copy whole postread")
 need(stat.S_IMODE(os.lstat(x["path"]).st_mode)==0o600,"data mode")
 after.append(dict(role=role,path=x["path"],**ident(raw[role]),original_and_copy_complete_postreads_equal=True))
need(read(ROOT/"review-f12-saved-data.py",METHOD)==src and read(ROOT/"frozen-recipe.json",RECIPE)==recipe_raw,"source recipe postread")
for p in (ROOT/"data-01",ROOT/"review-01.stdout",ROOT/"review-01.stderr"):
 need(not os.path.lexists(p),"review still not invoked")
report=dict(schema="heptakernel.f12-v2-independent-saved-review-preparation.v1",
 status="FRESH_COMPLETE_DATA_COPIES_AND_REVIEWER_AST_PARSE_PASS",method=METHOD,recipe=RECIPE,
 input_count=36,input_bytes=9244108,files_including_method=37,bytes_including_method=9244108+len(src),
 source_AST_parse_only=True,reviewer_function_calls=0,author_proof_decoder_target_calls=0,
 fresh_output_and_stdio_absent=True,complete_inputs=after)
blob=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
put(ROOT/"preparation-report.json",blob)
print(json.dumps(dict(status=report["status"],report=ident(blob),files=37,bytes=9244108+len(src),
 source_AST_parse_only=True,reviewer_calls=0,old_author_or_target_calls=0),sort_keys=True))
