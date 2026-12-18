import argparse,base64,hashlib,json,os,sys,time
from pathlib import Path
os.umask(0o077)
ROOT=Path(__file__).resolve().parent
STATE=ROOT/"recovery-state.json"
MANIFEST=ROOT/"transfer-manifest.json"
def require(value,message):
 if not value:raise AssertionError(message)
def identity(path):
 raw=Path(path).read_bytes()
 return {"path":str(path),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob_sha1":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def new_bytes(path,raw):
 path=Path(path)
 if path.exists():
  require(not path.is_symlink() and path.stat().st_nlink==1 and path.read_bytes()==raw,"existing local artifact differs")
 else:
  with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 return identity(path)
def json_bytes(value):return (json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
def new_json(path,value):return new_bytes(path,json_bytes(value))
def save_state(state):
 temporary=ROOT/("recovery-state.tmp-%d-%d"%(os.getpid(),time.time_ns()))
 new_bytes(temporary,json_bytes(state));os.replace(temporary,STATE)
 fd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
 return identity(STATE)
def read_json(path):return json.loads(Path(path).read_bytes())
def no_duplicate_keys(rows):
 result={}
 for key,value in rows:
  require(key not in result,"duplicate JSON key");result[key]=value
 return result
parser=argparse.ArgumentParser()
parser.add_argument("mode",choices=("prepare","finish"))
parser.add_argument("--first",type=int)
parser.add_argument("--count",type=int)
parser.add_argument("--attempt")
parser.add_argument("--outcome",type=Path)
args=parser.parse_args()
require(identity(MANIFEST)["sha256"]=="49408e4d7a54e49c32ef11b6efa67b8b5ebea38c331cc2fdd070697f5c324dca","manifest hash")
manifest=read_json(MANIFEST);state=read_json(STATE)
require(state["schema"]=="heptakernel.waitid-archive-local-recovery.v1","state schema")
require(state["pages_retained_in_remote_Git_blobs"]==60,"Git quota boundary changed")
if args.mode=="prepare":
 require(args.first==state["next_page"] and args.count in (1,2),"frontier/count mismatch")
 require(args.first+args.count<=205 and not state.get("pending_local_read"),"pending or out-of-range read")
 number=state.get("local_mode_attempt_count",0)+1;attempt="%05d-%05d-attempt%05d"%(args.first,args.first+args.count-1,number)
 expected=manifest["pages"][args.first:args.first+args.count]
 request={"host":"desktop","paths":[p["file"]["path"] for p in expected],
          "max_file_bytes":65536,"max_response_bytes":262144}
 record={"schema":"heptakernel.waitid-archive-local-read-request.v1","attempt":attempt,
         "first":args.first,"count":args.count,"request":request,"Git_requests":0,
         "original_archive_path":manifest["archive"]["path"]}
 request_id=new_json(ROOT/"responses"/(attempt+".request.json"),record)
 state["local_mode_attempt_count"]=number
 state["pending_local_read"]={"attempt":attempt,"first":args.first,"count":args.count,"request":request_id}
 save_state(state)
 print(json.dumps({"status":"PREPARED","attempt":attempt,"request":request,
                   "request_file":request_id,
                   "response_path":str(ROOT/"responses"/(attempt+".original-text.txt")),
                   "captured_result_path":str(ROOT/"responses"/(attempt+".captured-tool-result.json")),
                   "outcome_path":str(ROOT/"responses"/(attempt+".outcome.json"))},sort_keys=True))
else:
 pending=state.get("pending_local_read")
 require(pending and pending["attempt"]==args.attempt,"pending read mismatch")
 outcome=read_json(args.outcome)
 require(outcome["attempt"]==args.attempt and args.outcome.parent==ROOT/"responses","outcome binding")
 response_path=Path(outcome["original_text"]["path"])
 require(response_path==ROOT/"responses"/(args.attempt+".original-text.txt"),"response path")
 require(identity(response_path)==outcome["original_text"],"raw response hash")
 captured_path=Path(outcome["captured_tool_result"]["path"])
 require(captured_path==ROOT/"responses"/(args.attempt+".captured-tool-result.json") and identity(captured_path)==outcome["captured_tool_result"],"captured response binding")
 request_file=Path(pending["request"]["path"])
 require(identity(request_file)==pending["request"],"request changed")
 request_record=read_json(request_file)
 require(request_record["attempt"]==args.attempt and request_record["first"]==state["next_page"],"request frontier")
 raw=response_path.read_bytes()
 if outcome["is_error"]:
  state["local_mode_failures"].append({"attempt":args.attempt,"first":pending["first"],"count":pending["count"],
      "request":pending["request"],"outcome":identity(args.outcome),"original_text":identity(response_path),
      "transport_exception":outcome["transport_exception"],"original_job_status_changed":False})
  state.pop("pending_local_read");save_state(state)
  print(json.dumps({"status":"READ_FAILED_LOCAL_ORIGINAL_RETAINED","attempt":args.attempt,
                    "next_page":state["next_page"],"original_text":identity(response_path),
                    "git_retained_pages":60,"Git_requests":0},sort_keys=True))
 else:
  parsed=json.loads(raw,object_pairs_hook=no_duplicate_keys)
  first=pending["first"];count=pending["count"]
  require(isinstance(parsed.get("files"),list) and len(parsed["files"])==count,"file count")
  new_rows=[]
  for p,f in zip(manifest["pages"][first:first+count],parsed["files"]):
   require(f["path"]==p["file"]["path"] and f["size"]==p["file"]["bytes"] and f["sha256"]==p["file"]["sha256"] and f["eof"] is True,"source file binding")
   require(isinstance(f["version"],str),"file version")
   encoded=f["text"].encode("ascii")
   require(len(encoded)==p["file"]["bytes"] and hashlib.sha256(encoded).hexdigest()==p["file"]["sha256"],"base64 file bytes")
   require(hashlib.sha1(b"blob "+str(len(encoded)).encode()+b"\0"+encoded).hexdigest()==p["file"]["git_blob_sha1"],"base64 Git identity")
   decoded=base64.b64decode(encoded,validate=True)
   require(len(decoded)==p["raw_bytes"] and hashlib.sha256(decoded).hexdigest()==p["raw_sha256"],"decoded page bytes")
   basename="originals.tar.xz.%05d"%p["index"]
   b64_file=new_bytes(ROOT/"pages"/(basename+".b64"),encoded)
   raw_file=new_bytes(ROOT/"pages"/(basename+".bin"),decoded)
   row={"index":p["index"],"offset":p["offset"],"raw_bytes":p["raw_bytes"],"raw_sha256":p["raw_sha256"],
        "base64_file":b64_file,"raw_file":raw_file,"source_file_version":f["version"],
        "original_response_git_blob":None,"original_response_local_file":identity(response_path),
        "original_response_Git_readback_verified":False,"git_blob_retained":False,
        "git_branch_reachable":False,"local_byte_and_hash_checks_passed":True}
   new_json(ROOT/"pages"/(basename+".json"),row);new_rows.append(row)
  state["pages"].extend(new_rows)
  state["next_page"]+=count;state["pages_retained_locally"]+=count
  state["raw_bytes_retained"]+=sum(p["raw_bytes"] for p in new_rows)
  state["original_responses_retained_locally_pages"]+=count
  state["local_mode_batches"].append({"attempt":args.attempt,"first":first,"count":count,
      "request":pending["request"],"original_text":identity(response_path),
      "captured_tool_result":identity(captured_path),"outcome":identity(args.outcome),
      "Git_uploaded":False,"all_original_text_base64_and_raw_hashes_checked":True})
  state.pop("pending_local_read")
  if state["next_page"]==205:state["status"]="ALL_PAGES_LOCAL_COMPLETE_GIT_PARTIAL"
  save_state(state)
  new_json(ROOT/"checkpoints"/("state-%05d.json"%state["next_page"]),state)
  print(json.dumps({"status":state["status"],"first":first,"count":count,"next_page":state["next_page"],
      "local_raw_bytes":state["raw_bytes_retained"],"local_retained_pages":state["pages_retained_locally"],
      "git_retained_pages":state["pages_retained_in_remote_Git_blobs"],
      "branch_reachable_pages":state["pages_reachable_from_branch"],
      "original_text":identity(response_path),"Git_requests":0},sort_keys=True))
