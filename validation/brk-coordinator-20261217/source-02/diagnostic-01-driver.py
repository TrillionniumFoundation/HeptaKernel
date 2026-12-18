import hashlib,json,re,subprocess,sys,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent;OUT=TASK/"output";OUT.mkdir(exist_ok=False)
BASE=Path("/data/heptakernel-284970-build/brk-coordinator-native-01/source")
sys.path[:0]=[str(BASE/"tools"),str(BASE/"tests"),str(BASE)]
import vm_views_contract as contract
import bootstrap_hia_vm_views as vm
raw=(BASE/"src/disk_init_brk_coordinator.hepta").read_bytes()
sha=lambda x:hashlib.sha256(x).hexdigest()
assert sha(raw)=="f8bdb3b45261a510caaeac185275fe56247a5a45a2162f45f46561fa84dd0c3d"
compiler=Path("/home/qian-qi/heptakernel-284970-build/toolchains/vm-views-compiler/compiler-rebuilt-2")
compiler_raw=compiler.read_bytes();assert sha(compiler_raw)=="e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b"
functions={m[1].decode():m[0] for m in re.finditer(rb"^fn ([A-Za-z0-9_]+)\(.*?^end\n",raw,re.M|re.S)}
imports={m[1].decode():m[0] for m in re.finditer(rb"^import ([A-Za-z0-9_]+)\([^\n]+\n",raw,re.M)}
assert len(functions)==42 and len(imports)==8
def calls(body):return [x.decode() for x in re.findall(rb'"function":"([A-Za-z0-9_]+)"',body)]
def closure(name):
 pending=[name];seen=set()
 while pending:
  item=pending.pop()
  if item in seen:continue
  assert item in functions;seen.add(item)
  pending.extend(x for x in calls(functions[item]) if x in functions)
 return seen
types={"u64":1,"usize":2,"u32":3,"u8":4,"bool":5,"readbuf":6,"mutbuf":7}
effects={"read":2,"write":4,"trap":8,"privilege":16}
def signature(line,imported,count):
 if imported:
  m=re.match(rb"^import \w+\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)",line)
  args=[x.decode() for x in m[1].split(b",") if x]
 else:
  m=re.match(rb"^fn \w+\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)",line)
  args=[x.split(b":")[1].decode() for x in m[1].split(b",") if x]
 return ([types[x] for x in args],types[m[2].decode()],sum(effects[x.decode()] for x in m[3].split(b",") if x),count)
roots=["native_disk_init_brk_attach","native_disk_init_brk_syscall","bc_state","bc_transact",
       "bc_attach_validate","bc_clear","bc_change","bc_shadow","bc_publish",
       "bc_publish_packet","bc_prepare_finish","bc_commit"]
report=dict(schema="heptakernel.brk-coordinator-native-compiler-diagnostic.v1",status="FAIL",
 original_source_sha256=sha(raw),compiler_sha256=sha(compiler_raw),cases=[],
 subject_native_calls=0,privileged_host_calls=0,guest_executions=0,whole_caller_qualified=False,
 diagnostic_closure_compilation_is_not_full_component_qualification=True,started_ns=time.time_ns())
try:
 report["compiler_qualification"]=vm.validate_compiler(compiler.parent)
 for index,root in enumerate(roots):
  selected=closure(root);body=b"".join(value for name,value in functions.items() if name in selected)
  targets=calls(body);external={name:line for name,line in imports.items() if name in targets}
  source=b"hia-asm.v1 hepta.hia.program.vmviews.v1 selfhost_elf\nexports("+root.encode()+b")\n"+b"".join(external.values())+body
  directory=OUT/(str(index).zfill(2)+"-"+root);directory.mkdir()
  (directory/"source.hepta").write_bytes(source)
  started=time.time_ns()
  result=subprocess.run([str(compiler)],input=source,capture_output=True,env={"PATH":""},timeout=60)
  (directory/"stdout.bin").write_bytes(result.stdout);(directory/"stderr.bin").write_bytes(result.stderr)
  row=dict(root=root,functions=len(selected),function_sha256={n:sha(functions[n]) for n in sorted(selected)},
      source_sha256=sha(source),source_bytes=len(source),argv=[str(compiler)],environment={"PATH":""},
      returncode=result.returncode,stdout_bytes=len(result.stdout),stdout_sha256=sha(result.stdout),
      stderr_bytes=len(result.stderr),stderr_sha256=sha(result.stderr),started_ns=started,ended_ns=time.time_ns())
  if result.returncode==0:
   assert result.stdout.startswith(b"\x7fELF")
   expected_imports={n:signature(line,True,targets.count(n)) for n,line in external.items()}
   expected_exports={root:signature(functions[root],False,0)}
   row["inspection"]=contract.inspect_object(result.stdout,imports=expected_imports,exports=expected_exports)
  report["cases"].append(row)
  (directory/"report.json").write_text(json.dumps(row,indent=2,sort_keys=True)+"\n")
  print(json.dumps({k:row[k] for k in ("root","functions","returncode","stdout_bytes","stderr_bytes")}),flush=True)
 assert compiler.read_bytes()==compiler_raw and (BASE/"src/disk_init_brk_coordinator.hepta").read_bytes()==raw
 report.update(status="COMPLETE",native_compiler_invocations=len(roots),originals_read_back_unchanged=True)
except BaseException as error:
 report.update(error=repr(error),traceback=traceback.format_exc());raise
finally:
 report["ended_ns"]=time.time_ns();(OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
 print(json.dumps(dict(status=report["status"],cases=len(report["cases"]),error=report.get("error"))),flush=True)
