#!/usr/bin/env python3
import hashlib,json,os,shlex,shutil,subprocess,sys,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parents[1]
SOURCE=TASK/"source"
EVIDENCE=TASK/"evidence"
LOGS=EVIDENCE/"commands"
LOGS.mkdir(exist_ok=False)
manifest=json.loads((EVIDENCE/"make-inputs.json").read_bytes())
P="DISK_INIT_BRK_COORDINATOR_"
report=dict(schema="heptakernel.brk-linux-make-entry-preflight.v1",status="FAIL",
 base=manifest["base"],started_ns=time.time_ns(),commands=[],checks=[],
 scope=dict(new_native_compiles=0,new_native_calls=0,new_HIA_boots=0,new_Linux_boots=0,
            new_Linux_observation_histories=0,saved_Linux_campaign_verified=False,
            compiler_or_QEMU_launches=0,entry_preflight_only=True,
            default_syscall12_qualified=False,full_linux_acceptance="HOLD"))
def digest(raw):
 return hashlib.sha256(raw).hexdigest()
def identity(path):
 p=Path(path).resolve();raw=p.read_bytes()
 return dict(path=str(p),bytes=len(raw),sha256=digest(raw),
             git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def save(path,value):
 Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
def frozen():
 rows={}
 for item in manifest["source_files"]:
  current=identity(SOURCE/item["path"]);assert current["git_blob"]==item["git_blob"],item["path"]
  rows[item["path"]]=current
 return rows
env=dict(os.environ)
for name in ("MAKEFLAGS","MFLAGS","GNUMAKEFLAGS"):env.pop(name,None)
env["PYTHONDONTWRITEBYTECODE"]="1"
def command(name,argv):
 before=time.time_ns()
 process=subprocess.run(argv,cwd=SOURCE,env=env,stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
 out=LOGS/(name+".stdout");err=LOGS/(name+".stderr")
 out.write_bytes(process.stdout);err.write_bytes(process.stderr)
 row=dict(name=name,argv=list(map(str,argv)),cwd=str(SOURCE),returncode=process.returncode,
          started_ns=before,ended_ns=time.time_ns(),stdout=identity(out),stderr=identity(err))
 report["commands"].append(row)
 return process
def helper_argv(stdout):
 lines=stdout.decode().replace("\\\n"," ").splitlines()
 calls=[shlex.split(line) for line in lines if "tests/linux_brk_coordinator_history_reference.py" in line]
 assert len(calls)==1,calls
 return calls[0]
try:
 before=frozen()
 assert len(before)==133
 original=(EVIDENCE/"original-brk-coordinator.mk").read_bytes()
 assert identity(EVIDENCE/"original-brk-coordinator.mk")["git_blob"]==manifest["original_brk_make"]["git_blob"]
 assert (SOURCE/"tools/brk_coordinator.mk").read_bytes()==original+b"\ninclude tools/brk_coordinator_linux.mk\n"
 assert before["tests/linux_brk_coordinator_history_reference.py"]["git_blob"]=="c20ca339604730ca977a54a0afd8dad0dfb5d51a"
 report["checks"].append(dict(name="exact_sources_and_append_only_include",status="PASS",source_files=133,
                              original_makefiles=130,current_makefiles=131,helper_unchanged=True))
 make=shutil.which("make");assert make
 report["tools"]=dict(python=identity(sys.executable),make=identity(make))
 result=command("make-version",[make,"--version"])
 assert result.returncode==0 and b"GNU Make" in result.stdout and result.stderr==b""
 report["make_version"]=result.stdout.decode().splitlines()[0]
 result=command("actual-helper-help",[sys.executable,"-I","-S","-B","tests/linux_brk_coordinator_history_reference.py","--help"])
 assert result.returncode==0 and result.stderr==b""
 for flag in (b"--output",b"--hia-report",b"--linux-reference",b"--qemu",b"--verify-saved"):assert flag in result.stdout
 report["checks"].append(dict(name="actual_unchanged_helper_help",status="PASS"))
 examples=TASK/"dry examples"
 hia=examples/"hia report.json";selected=examples/"selected report.json";out=examples/"new output";qemu=examples/"pinned qemu"
 args=[make,"--no-print-directory","--just-print","test-linux-brk-coordinator",
       "PYTHON="+sys.executable,P+"LINUX_HIA_REPORT="+str(hia),
       P+"LINUX_REFERENCE="+str(selected),P+"LINUX_OUTPUT="+str(out),"QEMU="+str(qemu)]
 result=command("make-fresh-explicit-dry-run",args)
 assert result.returncode==0 and result.stderr==b""
 expected=[sys.executable,"-I","-S","-B","tests/linux_brk_coordinator_history_reference.py",
           "--hia-report",str(hia),"--linux-reference",str(selected),"--qemu",str(qemu),"--output",str(out)]
 assert helper_argv(result.stdout)==expected
 assert b"disk_init_brk_coordinator_build_support.py" not in result.stdout
 assert b"test_guest_brk_coordinator_qemu.py" not in result.stdout
 assert b"author_disk_init_brk_coordinator.py" not in result.stdout
 assert not examples.exists()
 report["checks"].append(dict(name="fresh_explicit_full_make_dry_run",status="PASS",helper_argv=expected.copy(),no_native_or_HIA_prerequisites=True,paths_with_spaces_preserved=True))
 guest=examples/"guest output"
 result=command("make-fresh-default-hia-dry-run",[make,"--no-print-directory","--just-print","test-linux-brk-coordinator",
   "PYTHON="+sys.executable,P+"GUEST_OUTPUT="+str(guest),P+"LINUX_REFERENCE="+str(selected),
   P+"LINUX_OUTPUT="+str(out),"QEMU="+str(qemu)])
 assert result.returncode==0 and result.stderr==b""
 expected[expected.index("--hia-report")+1]=str(guest/"report.json")
 assert helper_argv(result.stdout)==expected and not examples.exists()
 report["checks"].append(dict(name="fresh_hia_default_tracks_existing_guest_output",status="PASS",helper_argv=expected.copy()))
 saved=examples/"saved report.json"
 result=command("make-saved-dry-run",[make,"--no-print-directory","--just-print","verify-linux-brk-coordinator",
   "PYTHON="+sys.executable,P+"LINUX_REPORT="+str(saved),P+"LINUX_REFERENCE=",P+"LINUX_HIA_REPORT=","QEMU="])
 assert result.returncode==0 and result.stderr==b""
 expected=[sys.executable,"-I","-S","-B","tests/linux_brk_coordinator_history_reference.py","--verify-saved",str(saved)]
 assert helper_argv(result.stdout)==expected
 assert b"--hia-report" not in result.stdout and b"--linux-reference" not in result.stdout and b"--qemu" not in result.stdout
 assert not examples.exists()
 report["checks"].append(dict(name="saved_full_make_dry_run_without_fresh_inputs",status="PASS",helper_argv=expected,no_fresh_dependency=True))
 fixtures=EVIDENCE/"guard-fixtures";fixtures.mkdir()
 selected=fixtures/"unqualified selected fixture.json";hia=fixtures/"unqualified hia fixture.json"
 selected.write_bytes(b"guard-only fixture, not a qualified report\n");hia.write_bytes(b"guard-only fixture, not a qualified report\n")
 existing_dir=fixtures/"existing output";existing_dir.mkdir()
 sentinel=existing_dir/"preserve.bin";sentinel.write_bytes(b"existing bytes must not change\n")
 existing_file=fixtures/"existing output.bin";existing_file.write_bytes(b"existing file must not change\n")
 dangling=fixtures/"dangling output";dangling.symlink_to(fixtures/"absent destination")
 marker=EVIDENCE/"UNEXPECTED_HELPER_EXECUTION"
 forbidden=EVIDENCE/"forbidden-helper"
 forbidden.write_text("#!/bin/sh\nprintf '%s\\n' unexpected > "+shlex.quote(str(marker))+"\nexit 99\n")
 forbidden.chmod(0o755)
 safe_qemu=Path("/usr/bin/false");assert safe_qemu.is_file() and os.access(safe_qemu,os.X_OK)
 fresh_out=fixtures/"never-created-output"
 base_values={"PYTHON":str(forbidden),P+"LINUX_REFERENCE":str(selected),P+"LINUX_HIA_REPORT":str(hia),
              P+"LINUX_OUTPUT":str(fresh_out),"QEMU":str(safe_qemu)}
 cases=[
 ("fresh-empty-reference","test-linux-brk-coordinator",{P+"LINUX_REFERENCE":""},P+"LINUX_REFERENCE"),
 ("fresh-missing-reference","test-linux-brk-coordinator",{P+"LINUX_REFERENCE":str(fixtures/"missing selected")},P+"LINUX_REFERENCE"),
 ("fresh-directory-reference","test-linux-brk-coordinator",{P+"LINUX_REFERENCE":str(fixtures)},P+"LINUX_REFERENCE"),
 ("fresh-empty-hia","test-linux-brk-coordinator",{P+"LINUX_HIA_REPORT":""},P+"LINUX_HIA_REPORT"),
 ("fresh-missing-hia","test-linux-brk-coordinator",{P+"LINUX_HIA_REPORT":str(fixtures/"missing hia")},P+"LINUX_HIA_REPORT"),
 ("fresh-directory-hia","test-linux-brk-coordinator",{P+"LINUX_HIA_REPORT":str(fixtures)},P+"LINUX_HIA_REPORT"),
 ("fresh-empty-qemu","test-linux-brk-coordinator",{"QEMU":""},"QEMU"),
 ("fresh-missing-qemu","test-linux-brk-coordinator",{"QEMU":str(fixtures/"missing qemu")},"QEMU"),
 ("fresh-directory-qemu","test-linux-brk-coordinator",{"QEMU":str(fixtures)},"QEMU"),
 ("fresh-empty-output","test-linux-brk-coordinator",{P+"LINUX_OUTPUT":""},P+"LINUX_OUTPUT"),
 ("fresh-existing-directory","test-linux-brk-coordinator",{P+"LINUX_OUTPUT":str(existing_dir)},P+"LINUX_OUTPUT"),
 ("fresh-existing-file","test-linux-brk-coordinator",{P+"LINUX_OUTPUT":str(existing_file)},P+"LINUX_OUTPUT"),
 ("fresh-dangling-symlink","test-linux-brk-coordinator",{P+"LINUX_OUTPUT":str(dangling)},P+"LINUX_OUTPUT"),
 ("saved-empty-report","verify-linux-brk-coordinator",{P+"LINUX_REPORT":""},P+"LINUX_REPORT"),
 ("saved-missing-report","verify-linux-brk-coordinator",{P+"LINUX_REPORT":str(fixtures/"missing saved")},P+"LINUX_REPORT"),
 ("saved-directory-report","verify-linux-brk-coordinator",{P+"LINUX_REPORT":str(fixtures)},P+"LINUX_REPORT")]
 originals={str(p):identity(p) for p in (selected,hia,sentinel,existing_file)}
 for name,target,overrides,label in cases:
  values=dict(base_values);values.update(overrides)
  result=command(name,[make,"--no-print-directory",target,*[k+"="+v for k,v in values.items()]])
  assert result.returncode==2,(name,result.returncode,result.stdout,result.stderr)
  assert label.encode() in result.stderr,(name,result.stderr)
  assert result.stdout==b"",(name,result.stdout)
  assert not marker.exists() and not fresh_out.exists(),name
  report["checks"].append(dict(name=name,status="PASS",returncode=result.returncode,named_parameter=label,helper_not_started=True))
 assert {str(p):identity(p) for p in (selected,hia,sentinel,existing_file)}==originals
 assert dangling.is_symlink() and not dangling.exists()
 assert frozen()==before
 report.update(status="PASS",counts=dict(source_files_unchanged=133,complete_makefiles=131,
              actual_help_calls=1,full_make_dry_runs=3,make_guard_refusals=len(cases),
              unexpected_helper_executions=0),source_inputs=before,
              existing_output_bytes_unchanged=True,complete_sources_unchanged=True)
except BaseException as error:
 report.update(error=repr(error),traceback=traceback.format_exc())
 raise
finally:
 report["ended_ns"]=time.time_ns()
 save(EVIDENCE/"entry-preflight-report.json",report)
 print(json.dumps(dict(status=report["status"],counts=report.get("counts"),scope=report["scope"],
                      report=identity(EVIDENCE/"entry-preflight-report.json")),sort_keys=True),flush=True)
