import ast,hashlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
D=Path("/data/heptakernel-284970-build/native106-3d282b5fc6ba");ROOT=D/"source";C=D/"evidence/qualification-preparation82"
COMMIT="3d282b5fc6bad2127f00188ec6ce27c4be43793a";TREE="6a8c729a4330614982f5e426e0e82cc92aabe204"
def ident(path):
 path=Path(path);raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob_sha1=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def save(path,value):
 with Path(path).open("x") as f:json.dump(value,f,indent=2,sort_keys=True);f.write("\n")
freeze_path=D/"evidence/source-freeze-before.json";freeze_id=ident(freeze_path)
frozen=json.loads(freeze_path.read_bytes())
assert frozen["source_commit"]==COMMIT and frozen["source_tree"]==TREE and not frozen["problems"]
def sources():
 assert ident(freeze_path)==freeze_id
 for name,row in frozen["all_files"].items():
  path=ROOT/name;assert path.is_file() and not path.is_symlink()
  actual=ident(path)
  assert all(actual[k]==row[k] for k in ("bytes","sha256","git_blob_sha1")),name
  assert ("100755" if path.stat().st_mode&0o111 else "100644")==row["mode"],name
 return len(frozen["all_files"])
toolpath=D/"evidence/stage-init-report.json";tool_id=ident(toolpath);rows=json.loads(toolpath.read_bytes())["tools"]
def tools():
 assert ident(toolpath)==tool_id
 for row in rows:
  actual=ident(row["path"]);assert all(actual[k]==row[k] for k in ("bytes","sha256","git_blob_sha1")),row["path"]
 return len(rows)
def fixed_runtime():
 cache=ROOT/"build/disk-init-runtime"
 return dict(current=os.readlink(cache/"current"),
  report=ident((cache/"report.json").resolve()),
  image=ident((cache/"kernel-multiboot.elf").resolve()),
  revisions=sorted(p.name for p in (cache/"revisions").iterdir()))
E=D/"evidence/qualification-preflight83"
summary=dict(schema="heptakernel.native106-canonical-interpreter-preparation.v1",status="RUNNING",
 source_commit=COMMIT,source_tree=TREE,new_native_builds=0,new_HIA_guest_boots=0,new_Linux_executions=0,
 matrix_executed=False,histories_executed=False,full_linux_acceptance="HOLD",runtime_qualified=False)
started=time.monotonic()
try:
 assert sys.executable=="/usr/bin/python3.12"
 assert ident("/usr/bin/python3.12")["sha256"]=="6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410"
 assert os.environ["GITHUB_SHA"]==COMMIT
 summary["frozen_files_before"]=sources();summary["pinned_tools_before"]=tools()
 before=fixed_runtime();summary["runtime_before"]=before
 build_path=D/"evidence/build01/summary.json";build=json.loads(build_path.read_bytes())
 assert build["status"]=="BUILT_AND_INDEPENDENTLY_VERIFIED" and build["runtime_report"]==before["report"]
 assert before["report"]["sha256"]=="a8134a548e638f043bb8f1fb02a6bfc72a4b3e61e3a31d5f98876a531b595093"
 built=json.loads(Path(before["report"]["path"]).read_bytes())
 outputs={}
 for name,expected in (("matrix.py","fe4a5515d3d3c69fcbc3d46e3fd9529aec1b9c7e"),
                       ("original-nonblock-histories.py","f22618997f03c0324a698f2aaba49bfda219f867")):
  path=C/name;assert ident(path)["git_blob_sha1"]==expected
  source=path.read_text();tree=ast.parse(source,filename=str(path));compile(tree,str(path),"exec")
  functions=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="bound_execution_python"]
  assert len(functions)==1
  scope=dict(Path=Path,hashlib=hashlib,json=json,sys=sys)
  exec(compile(ast.Module(body=functions,type_ignores=[]),str(path),"exec"),scope)
  outputs[name]=scope["bound_execution_python"](build,built,build_path)
 assert outputs["matrix.py"]==outputs["original-nonblock-histories.py"]
 summary["execution_python_binding"]=outputs["matrix.py"]
 summary["syntax_checked_driver_files"]=2
 # Check three real original invocation identities without running verification.
 assert summary["execution_python_binding"]["invocation"]==build["independent_verify_command"][0]
 references=json.loads((D/"evidence/reference01/summary.json").read_bytes())
 assert references["status"]=="FIXED_LINUX604_AND_CLOEXEC_REFERENCE_PASS"
 expected_refs={k:v["identity"] for k,v in references["reports"].items()}
 for key,row in expected_refs.items():assert ident(row["path"])==row,key
 for row in references["consumer_layouts"]:assert ident(row["path"])==row
 summary["fixed_reference_reports"]=expected_refs
 mountrows=[line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
 names=("nonblock-pinned-linux","linux-ofd-nonblock-reference105","pinned-linux-shmem-cloexec","linux-owned-cloexec-reference")
 mountpoints={}
 for name in names:
  matching=[r for r in mountrows if r[4]==str(ROOT/"build"/name)]
  assert len(matching)==1 and "ro" in matching[0][5].split(",")
  mountpoints[name]=dict(path=matching[0][4],options=matching[0][5])
 summary["read_only_reference_mounts"]=mountpoints
 for name in ("complete-gates02","nonblock-histories02"):assert not (D/"evidence"/name).exists()
 assert set(p.name for p in (ROOT/"build").iterdir())==set(names)|{"disk-init-runtime"}
 for name,expected in (("matrix-request.json","748691010472773627155d5acacd79080f93fb80"),
                       ("history-request.json","7f169acb3dd7ef4aee95f5008eefa00f1e54aeaf")):
  path=C/name;assert ident(path)["git_blob_sha1"]==expected
  request=json.loads(path.read_bytes())
  assert request["args"][request["args"].index("--")+1]=="/usr/bin/python3.12"
  assert request["executable"]=="/usr/bin/bwrap" and request["host"]=="desktop"
  outputs[name]=ident(path)
 summary["requests"]={k:v for k,v in outputs.items() if k.endswith(".json")}
 name="tests/disk_init_fionbio_usercopy_closure.py"
 closure_source=ident(ROOT/name);expected=frozen["all_files"][name]
 assert all(closure_source[k]==expected[k] for k in ("bytes","sha256","git_blob_sha1"))
 assert "assert saved['command']['argv']==fresh['command']['argv']" in (ROOT/name).read_text()
 summary["original_closure_source"]=closure_source
 summary["original_closure_argv_assertion_unchanged"]=True
 summary["status"]="BOUND_INTERPRETER_AND_FROZEN_INPUTS_READY"
except BaseException as error:
 summary.update(status="FAILED",error=repr(error),traceback=traceback.format_exc());traceback.print_exc()
finally:
 try:
  summary["frozen_files_after"]=sources();summary["pinned_tools_after"]=tools()
  summary["runtime_after"]=fixed_runtime()
  assert summary["runtime_after"]==summary["runtime_before"]
 except BaseException as error:summary.update(status="FAILED",final_identity_error=repr(error));traceback.print_exc()
 summary["duration_seconds"]=time.monotonic()-started;save(E/"report.json",summary)
 print(json.dumps({k:summary[k] for k in ("status","error","final_identity_error","duration_seconds","frozen_files_after","pinned_tools_after") if k in summary},sort_keys=True),flush=True)
sys.exit(0 if summary["status"]=="BOUND_INTERPRETER_AND_FROZEN_INPUTS_READY" else 1)
