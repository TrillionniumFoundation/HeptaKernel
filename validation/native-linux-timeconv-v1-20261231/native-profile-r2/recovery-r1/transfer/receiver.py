#!/usr/bin/env python3
"""Receive bounded Base64 transport frames for four already-published evidence parts."""
import base64,hashlib,json,os,signal,stat,sys,termios,time,traceback,tty
from pathlib import Path
ROOT=Path(__file__).resolve().parent
CONTROL=json.loads((ROOT/"control.json").read_bytes())
DIRECTORY=ROOT/"delivery"
def require(ok,message):
 if not ok:raise ValueError(message)
def pin(path):
 b=path.read_bytes()
 return {"path":str(path),"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest(),"mode":stat.S_IMODE(path.stat().st_mode)}
def emit(value):
 print(json.dumps(value,sort_keys=True),flush=True)
def exact_read(n):
 data=bytearray()
 while len(data)<n:
  block=sys.stdin.buffer.read(min(n-len(data),65536))
  if not block:raise EOFError("Truncated transport frame")
  data.extend(block)
 return bytes(data)
def alarm(_signal,_frame):
 raise TimeoutError("Evidence receiver deadline exceeded")
old_terminal=None
report={"schema":"heptakernel.github-byte-recovery-result.v1","status":"RUNNING","pid":os.getpid(),"root":str(ROOT),"repository":CONTROL["repository"],"ref":CONTROL["ref"],"parts":[],"frames":[],"new_compilers":0,"new_target_calls":0,"new_library_loads":0,"new_tests":0,"new_guests":0,"qualification_reexecuted":False}
began=time.monotonic_ns()
try:
 require(CONTROL["schema"]=="heptakernel.github-byte-recovery-control.v1","Control schema")
 require(DIRECTORY.is_dir(),"Missing staged delivery metadata")
 for row in CONTROL["archive"]["parts"]:
  require(row["path"]==Path(row["path"]).name and not (DIRECTORY/row["path"]).exists(),"Part path not fresh")
 require(sys.stdin.isatty(),"Dedicated transport terminal required")
 old_terminal=termios.tcgetattr(sys.stdin.fileno());tty.setraw(sys.stdin.fileno())
 signal.signal(signal.SIGALRM,alarm);signal.alarm(1800)
 archive_hash=hashlib.sha256();archive_bytes=0;sequence=0
 emit({"status":"READY","pid":os.getpid(),"parts":4,"maximum_frame_characters":480000})
 with (ROOT/"receive-events.jsonl").open("x") as log:
  for index,row in enumerate(CONTROL["archive"]["parts"]):
   path=DIRECTORY/row["path"];offset=0
   with path.open("xb") as output:
    os.chmod(path,row["mode"])
    while offset<row["bytes"]:
     header=sys.stdin.buffer.readline(4096)
     require(header.endswith(b"\n"),"Incomplete frame header")
     message=json.loads(header)
     require(set(message)=={"sequence","part","offset","encoded_chars"},"Unexpected frame fields")
     require(all(type(message[k]) is int for k in message),"Frame integer fields")
     require(message["sequence"]==sequence and message["part"]==index and message["offset"]==offset,"Out-of-order frame")
     require(0<message["encoded_chars"]<=480000 and message["encoded_chars"]%4==0,"Frame size")
     encoded=exact_read(message["encoded_chars"])
     require(exact_read(1)==b"\n","Frame separator")
     raw=base64.b64decode(encoded,validate=True)
     require(len(raw)==min(360000,row["bytes"]-offset),"Decoded frame size")
     output.write(raw);output.flush();os.fsync(output.fileno())
     archive_hash.update(raw);archive_bytes+=len(raw)
     event={"sequence":sequence,"part":index,"offset":offset,"decoded_bytes":len(raw),"encoded_characters":len(encoded),"sha256":hashlib.sha256(raw).hexdigest()}
     offset+=len(raw);sequence+=1;report["frames"].append(event)
     log.write(json.dumps(event,sort_keys=True)+"\n");log.flush();os.fsync(log.fileno())
     emit({"status":"FRAME_WRITTEN","sequence":event["sequence"],"part":index,"offset_after":offset})
   actual=pin(path)
   require(all(actual[k]==row[k] for k in ("bytes","sha256","git_blob","mode")),"Saved part identity differs")
   report["parts"].append(actual);emit({"status":"PART_PASS","part":index,"bytes":actual["bytes"],"git_blob":actual["git_blob"]})
 require(archive_bytes==CONTROL["archive"]["compressed_bytes"] and archive_hash.hexdigest()==CONTROL["archive"]["compressed_sha256"],"Complete ordered stream identity differs")
 report.update(status="FULL_GITHUB_BYTE_RECOVERY_PASS",decoded_bytes=archive_bytes,compressed_sha256=archive_hash.hexdigest(),frame_count=sequence,events=pin(ROOT/"receive-events.jsonl"),controller=pin(Path(__file__).resolve()),control=pin(ROOT/"control.json"))
except BaseException as error:
 report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc())
finally:
 signal.alarm(0)
 if old_terminal is not None:termios.tcsetattr(sys.stdin.fileno(),termios.TCSANOW,old_terminal)
 report["elapsed_ns"]=time.monotonic_ns()-began
 with (ROOT/"report.json").open("x") as output:output.write(json.dumps(report,sort_keys=True,indent=2)+"\n")
 emit({"status":report["status"],"parts":len(report["parts"]),"frames":len(report["frames"]),"report":str(ROOT/"report.json"),"error":report.get("error")})
sys.exit(0 if report["status"]=="FULL_GITHUB_BYTE_RECOVERY_PASS" else 1)
