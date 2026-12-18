from pathlib import Path
import base64,hashlib,json,stat
ROOT=Path("/tmp/heptakernel-crc32-8180-01")
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+bytes([0])+raw).hexdigest()}
def read(path):
    before=path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink() and before.st_nlink==1
    raw=path.read_bytes();after=path.lstat()
    assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
    return raw,stat.S_IMODE(before.st_mode)
preflight_raw=read(ROOT/"native-preflight.json")[0]
assert identity(preflight_raw)["git_blob"]=="681c6fa6246c94dc664a33e8c1f655e87f4decf4"
preflight=json.loads(preflight_raw)
checked=0
for path,expected in preflight["inventory_before_this_receipt"].items():
    data,mode=read(Path(path))
    assert identity(data)=={k:expected[k] for k in ("bytes","sha256","git_blob")} and mode==expected["mode"]
    checked+=1
report_raw=read(ROOT/"native-01/report.json")[0]
report=json.loads(report_raw)
assert report["status"]=="NATIVE_BYTE_SEMANTICS_PASS" and len(report["commands"])==2
assert report["inputs_and_native_unchanged"] is True
files={}
for name in ["gcc-build.stdout","gcc-build.stderr","native.stdout","native.stderr"]:
    data,mode=read(ROOT/"native-01"/name)
    files[name]={"raw":data.decode(),"identity":identity(data),"mode":mode}
for row in report["commands"]:
    assert row["exit_code"]==0 and row["cleanup"]["closed"] is True
    assert row["cleanup"]["signals"]==[] and row["cleanup"]["reaped"]==[]
    for stream in ["stdout","stderr"]:
        assert row[stream]==files[row["label"]+"."+stream]["identity"]
    assert row["stderr"]["bytes"]==0
assert report["final_cleanup"]["closed"] is True and report["final_cleanup"]["signals"]==[] and report["final_cleanup"]["reaped"]==[]
obj=read(ROOT/"compile-01/crc32.o")[0]
native=read(ROOT/"native-01/crc32-native")[0]
assert identity(obj)==report["object"] and identity(native)==report["native"]
assert json.loads(files["native.stdout"]["raw"])==report["result"]
print(json.dumps({"schema":"heptakernel.crc32-original-native-files-read.v1","status":"SAVED_BYTES_AND_ALL_PRIOR_INPUTS_PASS","report_raw":report_raw.decode(),"report_identity":identity(report_raw),"streams":files,"object_base64":base64.b64encode(obj).decode(),"native_base64":base64.b64encode(native).decode(),"object":identity(obj),"native":identity(native),"all_fixed_preflight_files_checked":checked,"six_tools_and_two_helpers_postchecked":preflight["six_host_executables_and_two_helpers"],"new_subject_calls":0},sort_keys=True))
