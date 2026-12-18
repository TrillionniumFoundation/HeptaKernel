import hashlib,json,subprocess,time,traceback
from pathlib import Path
payload=json.loads(r'''{"task":"/data/heptakernel-284970-build/brk-coordinator-host-04","native_report":{"bytes":491123,"path":"/data/heptakernel-284970-build/brk-coordinator-native-05/output/native/report.json","sha256":"444be59750fedb9bfbafe5df471f686c21935a0f35e59530167de7173ace3d38"},"source_checkpoint":"c6e1800ede10606e98ccd97a2ba5e0c13802c0b8","source":"/data/heptakernel-284970-build/brk-coordinator-native-05/source","freeze":"/data/heptakernel-284970-build/brk-coordinator-native-05/source-freeze.json"}''')
task=Path(payload["task"]);task.mkdir(parents=True,exist_ok=False);(task/"tmp").mkdir()
source=Path(payload["source"])
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def save(path,value):path.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
report=dict(schema="heptakernel.brk-coordinator-host-execution.v2",status="FAIL",started_ns=time.time_ns(),source_checkpoint=payload["source_checkpoint"])
try:
 assert identity(payload["native_report"]["path"])==payload["native_report"]
 freeze_identity=identity(payload["freeze"]);frozen=json.loads(Path(payload["freeze"]).read_bytes());assert len(frozen)==3029
 for name,row in frozen.items():assert identity(source/name)==row
 pyroot=Path("/data/heptakernel-284970-build/python312-original-release-001/root")
 python=pyroot/"usr/bin/python3.12";assert identity(python)["sha256"]=="6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410"
 argv=["/usr/bin/bwrap","--ro-bind","/","/","--dev","/dev","--bind",str(task),str(task),
  "--ro-bind",str(python),"/usr/bin/python3.12","--ro-bind",str(pyroot/"usr/lib/python3.12"),"/usr/lib/python3.12",
  "--unsetenv","LD_LIBRARY_PATH","--unsetenv","LD_PRELOAD","--setenv","PATH","/usr/sbin:/usr/bin:/sbin:/bin",
  "--setenv","TMPDIR",str(task/"tmp"),"--chdir",str(task),"--","/usr/bin/python3","-I","-S","-B",
  str(source/"tests/test_disk_init_brk_coordinator.py"),"--native-report",payload["native_report"]["path"],"--output",str(task/"output")]
 save(task/"command.json",dict(argv=argv,python=identity(python),source_freeze=freeze_identity,native_report=payload["native_report"]))
 with (task/"campaign.stdout").open("wb") as out,(task/"campaign.stderr").open("wb") as err:
  result=subprocess.run(argv,stdout=out,stderr=err,timeout=600)
 report["returncode"]=result.returncode
 for name,row in frozen.items():assert identity(source/name)==row
 assert identity(payload["freeze"])==freeze_identity
 assert identity(payload["native_report"]["path"])==payload["native_report"]
 report.update(source_files_read_back=len(frozen),source_files_unchanged=True,native_report_unchanged=True,
  stdout=identity(task/"campaign.stdout"),stderr=identity(task/"campaign.stderr"))
 if (task/"output/report.json").is_file():report["campaign_report"]=identity(task/"output/report.json")
 assert result.returncode==0
 report["status"]="PASS"
except BaseException as error:
 report.update(error=repr(error),traceback=traceback.format_exc());raise
finally:
 report["ended_ns"]=time.time_ns();save(task/"execution-report.json",report);print(json.dumps(report,sort_keys=True),flush=True)
