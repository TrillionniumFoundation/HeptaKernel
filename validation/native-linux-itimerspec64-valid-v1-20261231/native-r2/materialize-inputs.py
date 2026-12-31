#!/usr/bin/env python3
"""Copy declared itimerspec64 inputs; complete native source freeze remains separate."""
import hashlib,json,os,stat,time,traceback
from pathlib import Path,PurePosixPath
ROOT=Path("/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2")
OLD=Path("/tmp/heptakernel-0095-timeconv-native-recovered-r1")
REPLACEMENTS={k:Path(v) for k,v in json.loads("{\"compatibility/native-linux-itimerspec64-valid-v1-abi.json\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/compatibility/native-linux-itimerspec64-valid-v1-abi.json\",\"compatibility/native-linux-itimerspec64-valid-v1-linux-source-lock.json\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/compatibility/native-linux-itimerspec64-valid-v1-linux-source-lock.json\",\"docs/native-linux-itimerspec64-valid-v1.md\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/docs/native-linux-itimerspec64-valid-v1.md\",\"src/linux_itimerspec64_valid_v1.hepta\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/src/linux_itimerspec64_valid_v1.hepta\",\"src/linux_itimerspec64_valid_v1.hepta.LICENSE\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/src/linux_itimerspec64_valid_v1.hepta.LICENSE\",\"tests/linux_itimerspec64_valid_v1_cases.py\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/linux_itimerspec64_valid_v1_cases.py\",\"tests/linux_itimerspec64_valid_v1_reference.c\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/linux_itimerspec64_valid_v1_reference.c\",\"tests/linux_itimerspec64_valid_v1_reference.py\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/linux_itimerspec64_valid_v1_reference.py\",\"tests/linux_reference/itimerspec64_valid_v1_locked/include/linux/stddef.h\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/linux_reference/itimerspec64_valid_v1_locked/include/linux/stddef.h\",\"tests/linux_reference/itimerspec64_valid_v1_locked/include/linux/time.h\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/linux_reference/itimerspec64_valid_v1_locked/include/linux/time.h\",\"tests/linux_reference/itimerspec64_valid_v1_locked/include/linux/time64.h\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/linux_reference/itimerspec64_valid_v1_locked/include/linux/time64.h\",\"tests/linux_reference/itimerspec64_valid_v1_locked/include/linux/types.h\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/linux_reference/itimerspec64_valid_v1_locked/include/linux/types.h\",\"tests/linux_reference/itimerspec64_valid_v1_locked/include/uapi/asm-generic/int-ll64.h\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/linux_reference/itimerspec64_valid_v1_locked/include/uapi/asm-generic/int-ll64.h\",\"tests/linux_reference/itimerspec64_valid_v1_locked/include/vdso/time64.h\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/linux_reference/itimerspec64_valid_v1_locked/include/vdso/time64.h\",\"tests/test_linux_itimerspec64_valid_v1_cases.py\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/test_linux_itimerspec64_valid_v1_cases.py\",\"tests/test_linux_itimerspec64_valid_v1_reference.py\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/test_linux_itimerspec64_valid_v1_reference.py\",\"tools/author_linux_itimerspec64_valid_v1.py\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tools/author_linux_itimerspec64_valid_v1.py\",\"compatibility/hia-link-disjoint-toolchain-lock.json\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/compatibility/hia-link-disjoint-toolchain-lock.json\",\"src/linux_time64_predicates_v1.hepta\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/src/linux_time64_predicates_v1.hepta\",\"tests/test_author_linux_time64_values_v1.py\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/test_author_linux_time64_values_v1.py\",\"tests/linux_itimerspec64_valid_v1_native_reference.py\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/linux_itimerspec64_valid_v1_native_reference.py\",\"tests/test_linux_itimerspec64_valid_v1_native_reference.py\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/test_linux_itimerspec64_valid_v1_native_reference.py\",\"docs/native-linux-itimerspec64-valid-v1-qualification.md\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/docs/native-linux-itimerspec64-valid-v1-qualification.md\",\"tests/linux_itimerspec64_valid_v1_native_adapter.py\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/linux_itimerspec64_valid_v1_native_adapter.py\",\"tests/test_linux_itimerspec64_valid_v1_native.py\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/test_linux_itimerspec64_valid_v1_native.py\",\"tests/test_linux_itimerspec64_valid_v1_native_contract.py\":\"/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/additional-inputs/tests/test_linux_itimerspec64_valid_v1_native_contract.py\"}").items()}
def digest(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read(path,expected):
 if path.resolve(strict=True)!=path:raise ValueError("Indirect input")
 st=path.lstat()
 if not stat.S_ISREG(st.st_mode):raise ValueError("Non-regular input")
 with path.open("rb") as f:
  a=os.fstat(f.fileno());raw=f.read();b=os.fstat(f.fileno())
 stamp=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_mode)
 if not stamp(st)==stamp(a)==stamp(b)==stamp(path.lstat()):raise ValueError("Unstable input")
 actual=digest(raw)
 if any(actual[k]!=v for k,v in expected.items() if k in actual):raise ValueError("Input byte identity")
 if "mode" in expected and stat.S_IMODE(st.st_mode)!=expected["mode"]:raise ValueError("Input mode")
 return raw
def safe(name):
 p=PurePosixPath(name)
 if p.is_absolute() or p.as_posix()!=name or any(x in ("",".","..") or x.startswith(".hepta-") for x in p.parts):raise ValueError("Unsafe path")
 return p
def write(path,raw,row):
 path.parent.mkdir(parents=True,exist_ok=True)
 with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 path.chmod(row["mode"]);read(path,row)
out=ROOT/"input-materialization-r1";out.mkdir(exist_ok=False)
report={"schema":"heptakernel.itimerspec64-valid-native-input-materialization.v1","scope":"DECLARED_COMPLETE_NATIVE_INPUTS_BEFORE_READONLY_PREFLIGHT","status":"RUNNING","root":str(ROOT),"previous_root":str(OLD),"files":[],"new_tests":0,"new_compilers":0,"new_targets":0,"new_decoders":0,"new_guests":0}
began=time.monotonic_ns()
try:
 old=json.loads(read(OLD/"preservation/input-manifest.json",{"sha256":"6794a44b1c6959a7a03dd5b38cb16f99012191237e515d79e4cf1f1f557be059"}))
 new=json.loads(read(ROOT/"input-manifest.json",{"sha256":"b250a3729772fad09fc6247a19f4cfae21eddd6dcbb5ad2b2de7307c0807a7e5"}))
 if old["qualified_files"]!=new["qualified_files"] or old["external_tools"]!=new["external_tools"]:raise ValueError("Tool identities changed")
 for group,folder,old_count,new_count in (("source_files","worktree",157,182),("qualified_files","qualified-tools",43,43)):
  before={x["path"]:x for x in old[group]};after={x["path"]:x for x in new[group]}
  if len(before)!=old_count or len(after)!=new_count or len(after)!=len(new[group]) or not set(before)<=set(after):raise ValueError("Inventory changed")
  if any(before[name]!=after[name] for name in before):raise ValueError("Existing qualified input changed")
  (ROOT/folder).mkdir(exist_ok=False)
  for row in new[group]:
   name=row["path"];relative=safe(name)
   origin=REPLACEMENTS[name] if folder=="worktree" and name in REPLACEMENTS else (OLD/"campaign" if folder=="worktree" else OLD)/folder/relative
   raw=read(origin,row)
   if any(digest(raw)[k]!=row[k] for k in ("bytes","sha256","git_blob")):raise ValueError("New source identity")
   write(ROOT/folder/relative,raw,row)
   report["files"].append({"path":folder+"/"+name,"origin":str(origin),"mode":row["mode"],**digest(raw)})
 capture={"bytes":5273,"sha256":"e1186b4782b5d421cc782197f82c59dcec8eed3cd5c6be6038b9651bdbfa9909","git_blob":"0afed1dadaf0fade7bffe9ce0e602c200b5863e6","mode":420}
 write(ROOT/"capture-command.py",read(Path("/tmp/heptakernel-0095-itimerspec64-valid-v1-public-make-r1/capture-command.py"),capture),capture)
 for row in new["external_tools"]:read(Path(row["path"]),row)
 report.update(status="DECLARED_INPUTS_MATERIALIZED",source_files=182,source_bytes=sum(x["bytes"] for x in new["source_files"]),qualified_files=43,qualified_bytes=sum(x["bytes"] for x in new["qualified_files"]),added_sources=sorted({x["path"] for x in new["source_files"]}-{x["path"] for x in old["source_files"]}),previous_source_tree_unchanged=True,compiler_tool_identities_unchanged=True)
except BaseException as error:
 report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());raise
finally:
 report["elapsed_ns"]=time.monotonic_ns()-began
 raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
 with (out/"report.json").open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 (out/"report.json").chmod(0o600)
 print(json.dumps({k:v for k,v in report.items() if k!="files"},sort_keys=True),flush=True)
