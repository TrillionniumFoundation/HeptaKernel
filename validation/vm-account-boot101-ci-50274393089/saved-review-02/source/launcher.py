#!/usr/bin/env python3
"""One bounded invocation of the frozen pure saved-byte boot101 reader."""
import hashlib,json,os,resource,signal,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__: raise SystemExit("Assertions required")
ROOT=Path("/tmp/heptakernel-8180-boot101-third-saved-review-02")
READER=ROOT/"bound-review.py"
SAVED=Path("/workspace/scratch/8180d1087e74/boot101-original-zip-custody-03/saved")
EXPECTED_READER={"bytes":25179,"sha256":"38246ccf54569fe9366f478ee22ffc9b7ea9b155b2b3b3e4b7f297718c07de07","git_blob":"f5aa723d0d654a70757d5c458a0309451439a786"}
EXPECTED_PYTHON={"bytes":6832784,"sha256":"889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9","git_blob":"ee8afb83ea219b70c13b3ac69c4df11498b05fea"}
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
os.umask(0o077)
assert ROOT.resolve(strict=True)==ROOT and READER.resolve(strict=True)==READER and SAVED.resolve(strict=True)==SAVED
assert identity(READER.read_bytes())==EXPECTED_READER
self_raw=Path(__file__).read_bytes()
assert identity(self_raw)["git_blob"]==os.environ["HEPTAKERNEL_SAVED_REVIEW_LAUNCHER_GIT_BLOB"]
assert identity(Path("/usr/bin/python3").resolve(strict=True).read_bytes())==EXPECTED_PYTHON and sys.version_info[:3]==(3,13,5)
execution=ROOT/"execution";execution.mkdir(mode=0o700)
results=ROOT/"results";results.mkdir(mode=0o700)
output=results/"attempt-02";assert not output.exists()
argv=["/usr/bin/python3","-I","-S","-B",str(READER),"--source-root",str(ROOT/"sources"),"--saved-root",str(SAVED),"--tool-snapshot",str(ROOT/"tool/objdump.snapshot"),"--output",str(output)]
environment={"PATH":"","LC_ALL":"C","PYTHONHASHSEED":"0"}
record={"schema":"heptakernel.boot101-third-saved-review-execution-start.v1","argv":argv,"environment":environment,"python":EXPECTED_PYTHON,"reader":EXPECTED_READER,"launcher":identity(self_raw),"wall_timeout_seconds":600,"address_space_bytes":2147483648,"per_file_bytes":67108864,"input_output_maximum_bytes":134217728,"start_wall_ns":time.time_ns(),"original_subject_calls":0}
with (execution/"start.json").open("xb") as f:
    f.write((json.dumps(record,sort_keys=True,indent=2)+"\n").encode());f.flush();os.fsync(f.fileno())
for descriptor,name in ((1,"stdout"),(2,"stderr")):
    fd=os.open(str(execution/name),os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.dup2(fd,descriptor);os.close(fd)
fd=os.open("/dev/null",os.O_RDONLY);os.dup2(fd,0);os.close(fd)
resource.setrlimit(resource.RLIMIT_AS,(2147483648,2147483648))
resource.setrlimit(resource.RLIMIT_FSIZE,(67108864,67108864))
resource.setrlimit(resource.RLIMIT_CPU,(600,600))
signal.alarm(600)
os.execve("/usr/bin/python3",argv,environment)
