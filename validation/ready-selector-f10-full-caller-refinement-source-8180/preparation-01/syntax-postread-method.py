import hashlib,json,os,stat
from pathlib import Path
STAGE=Path("/tmp/heptakernel-8180-f10-full-caller-materialization-r-01")
ROOT=Path("/tmp/heptakernel-8180-f10-full-caller-proof-r-01")
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def snap(v):
 return {"dev_decimal":str(v.st_dev),"ino_decimal":str(v.st_ino),"mode_octal":format(stat.S_IMODE(v.st_mode),"04o"),"size_decimal":str(v.st_size),"mtime_ns_decimal":str(v.st_mtime_ns),"ctime_ns_decimal":str(v.st_ctime_ns)}
def rd(p,pin=None):
 p=Path(p);q=Path("/")
 for part in p.parts[1:]:
  q=q/part;s=os.lstat(q);assert not stat.S_ISLNK(s.st_mode)
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,"rb") as f:
  a=os.fstat(f.fileno());assert stat.S_ISREG(a.st_mode) and stat.S_IMODE(a.st_mode)==0o600
  b=f.read(4194305);z=os.fstat(f.fileno())
 n=os.lstat(p);assert snap(a)==snap(z)==snap(n) and len(b)==a.st_size<=4194304
 got=ident(b)
 if pin is not None: assert all(got.get(k)==v for k,v in pin.items())
 return b,{"path":str(p),**got,"stat_before":snap(a),"stat_after":snap(z),"named_stat_after":snap(n),"complete_read":True,"no_symlink_components":True,"mode":"0600"}
recipe_raw,recipe_receipt=rd(STAGE/"first-data-recipe.json",{"bytes":17864,"sha256":"0b69bdd00ea954f1fe6e9b93795dd02e201e5b8ce5d5519d98db451dc53592a8","git_blob":"fd057e289fa60d88500c16256dc0e60054acabd0"})
original_raw,original_receipt=rd(STAGE/"data-01/materialization-report.json",{"bytes":126466,"sha256":"2c526010795b0286ce98acadb5fce62648dfecdaa710dcc06090813727e7e387","git_blob":"eddf1f71412d71fc9756e22ecf66ee98940d393c"})
recipe=json.loads(recipe_raw);original=json.loads(original_raw)
expected=dict(recipe["fixed_inputs"])
expected["observer"]={"path":str(ROOT/"observe-f10-full-caller.mjs"),**{k:recipe["observer"][k] for k in ("bytes","sha256","git_blob")}}
assert len(expected)==21
before={row["role"]:row for row in original["copied_inputs_complete_postread"]}
rows=[]
for role,pin in expected.items():
 b,got=rd(pin["path"],{k:pin[k] for k in ("bytes","sha256","git_blob")})
 actual={"role":role,**got};assert actual==before[role]
 rows.append(actual)
streams=[]
for name in ("checker-syntax-01.stdout","checker-syntax-01.stderr","observer-syntax-01.stdout","observer-syntax-01.stderr"):
 b,r=rd(STAGE/name);assert b==b""
 streams.append({**r,"complete_text":""})
fresh=[recipe["fresh_paths"][k] for k in ("output_directory","complete_stdout","complete_stderr")]
for p in fresh: assert not os.path.lexists(p)
assert not os.path.lexists(STAGE/"data-01/failure.json")
inventory=[]
for d,subs,files in os.walk(ROOT,followlinks=False):
 assert stat.S_IMODE(os.lstat(d).st_mode)==0o700
 for name in subs: assert Path(d)/name==ROOT/"inputs" and not stat.S_ISLNK(os.lstat(Path(d)/name).st_mode)
 for name in files: inventory.append(str(Path(d)/name))
assert sorted(inventory)==sorted(pin["path"] for pin in expected.values())
out={"schema":"heptakernel.f10-final-source-syntax-and-preparation-postread.v1","status":"FINAL_SOURCES_SYNTAX_STREAMS_AND_21_COMPLETE_INPUT_POSTREADS_PASS","recipe":recipe_receipt,"materialization_report":original_receipt,"files":rows,"file_count":21,"total_bytes":sum(row["bytes"] for row in rows),"all_materialization_copy_stat_and_whole_identities_unchanged":True,"complete_syntax_streams":streams,"fresh_proof_output_and_stream_paths":[{"path":p,"absent":True} for p in fresh],"materialization_failure_marker_absent":True,"checker_or_observer_evaluations":0,"proof_API_calls":0,"old_methods_target_compiler_guest_calls":0,"syntax_terminal_exit_codes_supplied_separately_by_original_tool_records":True}
raw=(json.dumps(out,sort_keys=True,indent=2)+"\n").encode("ascii")
p=STAGE/"data-01/syntax-postread.json";fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as f: f.write(raw);f.flush();os.fsync(f.fileno())
again,_=rd(p,ident(raw));assert again==raw
print(json.dumps({"status":out["status"],"file_count":21,"total_bytes":out["total_bytes"],"report":{"path":str(p),**ident(raw)}},sort_keys=True))
