#!/usr/bin/env python3
"""Four ordinary-file kernel quota cases; no original Analyzer/driver calls."""
import errno,hashlib,json,os,pathlib,resource,subprocess,sys
BASE=pathlib.Path("/tmp/heptakernel-8180-remote13-quota-tests-01")
SOURCE=BASE/"quota-launcher.py"
EXPECTED="a8dbf33edb0b5d0224b1d615e5c192c254c62e39"
def ident(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def need(x,m):
 if not x:raise ValueError(m)
def one(name):
 raw=SOURCE.read_bytes();need(ident(raw)["git_blob"]==EXPECTED,"exact whole launcher")
 ns={"__name__":"_quota_data_only","__file__":str(SOURCE),"__package__":None}
 exec(compile(raw,str(SOURCE),"exec",dont_inherit=True),ns)
 folder=BASE/name
 resource.setrlimit(resource.RLIMIT_FSIZE,(ns["MAX_FILE"],ns["MAX_FILE"]))
 q=ns["TwoFileQuota"](folder/"analysis",1024,folder/"quota.json");q.install();q.directory.mkdir()
 first=q.directory/"decoded-instructions.jsonl";second=q.directory/"report.json"
 rejection=None
 if name=="two-files-exact-1024":
  first.write_bytes(b"a"*512);second.write_bytes(b"b"*512)
  need(first.stat().st_size==512 and second.stat().st_size==512,"exact allowance fits")
 elif name=="second-file-kernel-EFBIG":
  first.write_bytes(b"a"*768)
  try:second.write_bytes(b"b"*512)
  except OSError as error:rejection={"type":type(error).__name__,"errno":error.errno};need(error.errno==errno.EFBIG,"kernel EFBIG")
  else:raise ValueError("overbudget write accepted")
  need(first.stat().st_size==768 and second.stat().st_size==256,"kernel stops second file at remaining256")
 elif name=="concurrent-writer-refused":
  with first.open("xb",buffering=0) as f:
   f.write(b"a"*11)
   try:second.open("xb")
   except ValueError as error:rejection={"type":type(error).__name__,"message":str(error)};need("one exclusive" in str(error),"writer rejection")
   else:raise ValueError("two writable descriptors admitted")
  need(not second.exists(),"second writer refused before create")
 elif name=="unrelated-output-refused":
  try:(folder/"unrelated").write_bytes(b"x")
  except ValueError as error:rejection={"type":type(error).__name__,"message":str(error)};need("only the original two" in str(error),"path rejection")
  else:raise ValueError("unrelated output admitted")
  need(not (folder/"unrelated").exists(),"no unrelated file created")
 else:raise ValueError("unknown authored case")
 q.finish(0,None)
 need(SOURCE.read_bytes()==raw,"whole source unchanged")
 print(json.dumps({"case":name,"status":"PASS","rejection":rejection,"files":q.sizes(),
  "quota_receipt":ident((folder/"quota.json").read_bytes()),"original_driver_calls":0,"Analyzer_calls":0},sort_keys=True))
def main():
 need(not (BASE/"report.json").exists(),"fresh data test report")
 raw=SOURCE.read_bytes();need(ident(raw)["git_blob"]==EXPECTED,"source before calls")
 rows=[]
 for name in ["two-files-exact-1024","second-file-kernel-EFBIG","concurrent-writer-refused","unrelated-output-refused"]:
  (BASE/name).mkdir(mode=0o700)
  argv=[sys.executable,"-I","-S","-B",str(pathlib.Path(__file__).resolve()),"--case",name]
  result=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,env={"PATH":"","LC_ALL":"C","PYTHONHASHSEED":"0"})
  for stream,data in [("stdout",result.stdout),("stderr",result.stderr)]:
   p=BASE/name/stream;p.write_bytes(data);p.chmod(0o600)
  row={"case":name,"argv":argv,"exit_code":result.returncode,"stdout":ident(result.stdout),"stderr":ident(result.stderr)}
  if result.returncode==0 and not result.stderr:row["result"]=json.loads(result.stdout)
  rows.append(row)
 need(SOURCE.read_bytes()==raw,"source after calls")
 result={"schema":"heptakernel.vm-stat-account-thirteen-kernel-quota-data-regression.v1",
  "status":"PASS" if all(r.get("result",{}).get("status")=="PASS" for r in rows) else "FAIL",
  "source":ident(raw),"method":ident(pathlib.Path(__file__).read_bytes()),"cases":rows,
  "data_only_subprocesses":4,"original_driver_calls":0,"Analyzer_calls":0,"actual_guest":0}
 p=BASE/"report.json";p.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");p.chmod(0o600)
 print(json.dumps({"status":result["status"],"report":ident(p.read_bytes())},sort_keys=True))
 return 0 if result["status"]=="PASS" else 1
if __name__=="__main__":
 if len(sys.argv)==3 and sys.argv[1]=="--case":one(sys.argv[2])
 else:raise SystemExit(main())
