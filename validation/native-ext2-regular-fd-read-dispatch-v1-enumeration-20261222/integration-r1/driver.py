#!/usr/bin/env python3
from __future__ import annotations
import hashlib,json,os,stat,subprocess,sys
from pathlib import Path
payload=json.load(sys.stdin)
base=Path("/home/qian-qi/.heptakernel-active-6caa/ext2-regular-fd-read-dispatch-v1-integration-r1")
assert not base.exists()
base.mkdir(mode=0o700)
root=base/"candidate";root.mkdir(mode=0o700)
def identity(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
files=payload["files"]
assert set(files)=={"Makefile","tools/ext2_regular_fd_read_dispatch_v1.mk","docs/native-ext2-regular-fd-read-dispatch-v1-build.md"}
for rel,body in files.items():
 path=root/rel;path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 with path.open("xb") as stream:stream.write(body.encode())
 path.chmod(0o644)
mk=files["tools/ext2_regular_fd_read_dispatch_v1.mk"]
assert "$(shell" not in mk and "$(eval" not in mk and "include " not in mk
assert not any(line.startswith("\t+") for line in mk.splitlines())
assert files["Makefile"]==payload["original_make"]+"\n# Typed ordinary regular-file read/pread dispatch qualification.\ninclude tools/ext2_regular_fd_read_dispatch_v1.mk\n"
targets=["check-ext2-regular-fd-read-dispatch-v1-source","restore-ext2-regular-fd-read-dispatch-v1-tools","build-ext2-regular-fd-read-dispatch-v1-native","test-ext2-regular-fd-read-dispatch-v1","verify-ext2-regular-fd-read-dispatch-v1-saved"]
command=["/usr/bin/make","--no-builtin-rules","--no-builtin-variables","--warn-undefined-variables","-n","-f","tools/ext2_regular_fd_read_dispatch_v1.mk",*targets,"REGFD_READ_V1_WORK="+str(base/"work with spaces"),"REGFD_READ_V1_CORE_COMPILER=/qualified/core","REGFD_READ_V1_VIEWS_COMPILER_DIR=/qualified/views","REGFD_READ_V1_DISJOINT_COMPILER_DIR=/qualified/disjoint"]
env={k:v for k,v in os.environ.items() if k not in ("MAKEFLAGS","MFLAGS","GNUMAKEFLAGS")}
completed=subprocess.run(command,cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
(base/"make-dry-run.stdout").write_bytes(completed.stdout)
(base/"make-dry-run.stderr").write_bytes(completed.stderr)
assert completed.returncode==0 and completed.stderr==b"", (completed.returncode,completed.stderr.decode())
text=completed.stdout.decode()
for value in ("--check","--source-only","--restore-tools","--core-compiler","--graph-report","--verify-only"):
 assert value in text,value
assert not (base/"work with spaces").exists()
rows={name:identity((root/name).read_bytes()) for name in files}
assert all((root/name).read_bytes()==body.encode() for name,body in files.items())
report=dict(schema="heptakernel.regular-read-dispatch-make-integration.v1",status="PASS",files=rows,targets=targets,command=command,returncode=completed.returncode,stdout=identity(completed.stdout),stderr=identity(completed.stderr),isolated_target_file=True,root_makefile_parsed=False,original_make_bytes_preserved=True,paths_with_spaces_quoted=True,new_hia_compilers=0,new_gate_calls=0,new_native_calls=0,new_guest_executions=0)
(base/"driver.py").write_text(payload["driver"])
(base/"request-input.json").write_text(json.dumps(payload,indent=2,sort_keys=True)+"\n")
raw=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
(base/"report.json").write_bytes(raw)
print(json.dumps(dict(status="PASS",base=str(base),report=identity(raw),targets=5,files=rows,new_native_calls=0),sort_keys=True))
