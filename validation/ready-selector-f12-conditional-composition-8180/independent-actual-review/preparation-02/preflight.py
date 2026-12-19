# SPDX-License-Identifier: MIT
"""Fresh data copies and AST parse only. Never import or call reviewer or author code."""
import ast, hashlib, json, os, stat
from decimal import Decimal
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
METHOD=json.loads(r'''{"bytes":76046,"sha256":"d2134ea53d0a3ef52ef0e76fa66174b62292d4b84e7e531e53c20ee6a695e088","git_blob":"df21ab24283005f33b018bf39551c5a37c4a13ff"}''')
RECIPE=json.loads(r'''{"bytes":18286,"sha256":"d46b50a4dbeda46fa9ad424175b34a746e7fbde6102d47ad0fb464ec99e71224","git_blob":"4a7965fd8f9e53c28f25d483da8096e1f29b2025"}''')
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

OLD_METHOD=json.loads(r'''{"bytes":75991,"sha256":"2f8dfea8a9bd05e972a14ccbcf8d986d4c72fcfaa52ab605ca234640a70f3632","git_blob":"2e5911bc329f9e4fb5189aff4e094888f003c655"}''')
OLD_FAILURE=json.loads(r'''{"bytes":1988,"sha256":"28656f4f8c0d4bdb065108eb3b743a580daf7195727f75a9bb7073b19812fa66","git_blob":"e81ae986258eb6533bc374c698970470421e2d4f"}''')
OLD_STDERR=json.loads(r'''{"bytes":1887,"sha256":"d8478cdfa4ae09700cc5327fe4cc708fc0f4c3026b102aa36b351d73cbf3feb1","git_blob":"1f21bf6d73d1fa81c129c689423efdae72d8cadd"}''')
for name in ("review-f12-saved-data-v2.py","frozen-recipe-v2.json"):
 os.chmod(ROOT/name,0o600)
src=read(ROOT/"review-f12-saved-data-v2.py",METHOD)
recipe_raw=read(ROOT/"frozen-recipe-v2.json",RECIPE);recipe=json.loads(recipe_raw)
ast.parse(src,filename=str(ROOT/"review-f12-saved-data-v2.py"),mode="exec")
read(ROOT/"review-f12-saved-data.py",OLD_METHOD)
read(ROOT/"data-01"/"failure.json",OLD_FAILURE)
read(ROOT/"review-01.stderr",OLD_STDERR)
need(not (ROOT/"data-01"/"review-report.json").exists(),"old failure not rewritten")
for path in (ROOT/"data-02",ROOT/"review-02.stdout",ROOT/"review-02.stderr",ROOT/"preparation-v2-report.json"):
 need(not os.path.lexists(path),"fresh v2 output")
rows=recipe["inputs"];need(len(rows)==36 and sum(x["bytes"] for x in rows)==9244108,"fixed inventory")
records=[]
for x in rows:
 raw=read(Path(x["path"]),x)
 need(stat.S_IMODE(os.lstat(x["path"]).st_mode)==0o600,"fixed data mode")
 records.append(dict(role=x["role"],**ident(raw)))
actual=json.loads(read(ROOT/"packet"/"conditional-composition-report.json",next(x for x in rows if x["role"]=="packet:conditional-composition-report.json")),parse_float=Decimal)
decimals=[]
def walk(value,path):
 if isinstance(value,Decimal):decimals.append(dict(path=path,exact_decimal=str(value)))
 elif isinstance(value,dict):
  for k,v in value.items():walk(v,path+"."+k)
 elif isinstance(value,list):
  for i,v in enumerate(value):walk(v,path+"["+str(i)+"]")
walk(actual,"actual_report")
need(decimals==[],"no Decimal is carried by any saved actual result field")
need(read(ROOT/"review-f12-saved-data-v2.py",METHOD)==src and read(ROOT/"frozen-recipe-v2.json",RECIPE)==recipe_raw,"whole method/recipe after read")
report=dict(schema="heptakernel.f12-independent-saved-review-v2-preflight.v1",status="V2_FIXED_INPUTS_AST_AND_EXACT_NUMBER_OUTPUT_SCHEMA_PASS",
 method=METHOD,recipe=RECIPE,input_count=36,input_bytes=9244108,files_including_method=37,bytes_including_method=9244108+len(src),
 whole_inputs=records,source_AST_parse_only=True,reviewer_calls=0,author_or_target_calls=0,
 original_failed_reader_unchanged=True,old_failure=OLD_FAILURE,old_stderr=OLD_STDERR,
 data02_and_stdio02_absent=True,actual_result_Decimal_nodes=decimals,
 output_dataflow_note="Reviewer output copies only complete actual-result fields, original premise strings, exact identities, integer counts and freshly constructed metadata. Original wall_time_seconds Decimal values are compared but terminal() outputs only chunk/exit and raw tool-output identity. json.dumps retains its strict default: any unexpected Decimal in a new output fails; no float conversion is installed.")
out=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
put(ROOT/"preparation-v2-report.json",out)
print(json.dumps(dict(status=report["status"],report=ident(out),source_AST_only=True,reviewer_calls=0,files=37,bytes=9244108+len(src),fresh_v2_paths=True,old_failure_unchanged=True,output_decimal_nodes=0),sort_keys=True))
