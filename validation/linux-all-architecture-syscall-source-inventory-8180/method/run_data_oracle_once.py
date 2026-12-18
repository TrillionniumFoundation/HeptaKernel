#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One bounded saved-data oracle invocation; no subject or retry."""
from pathlib import Path
import hashlib
import json
import resource
import subprocess
import time

ROOT = Path("/tmp/heptakernel-8180-linux-syscall-abi-01")
METHOD = ROOT / "source/check_linux_syscall_abi_inventory_data.py"
ARGV = ["/usr/bin/python3", "-I", "-S", "-B", str(METHOD), "--root", str(ROOT),
        "--output", str(ROOT / "oracle-01.report.json")]
PREFIX = ROOT / "oracle-01"


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def limits():
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 * 1024, 64 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


for extension in (".stdout", ".stderr", ".execution.json", ".report.json"):
    if Path(str(PREFIX) + extension).exists():
        raise SystemExit("Fresh pure-data execution only")
start = time.monotonic()
process = subprocess.Popen(ARGV, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           cwd=ROOT, env={"PATH": "", "LC_ALL": "C"}, preexec_fn=limits)
timeout = False
try:
    out, err = process.communicate(timeout=60)
except subprocess.TimeoutExpired:
    timeout = True
    process.kill()
    out, err = process.communicate()
elapsed = time.monotonic() - start
for extension, raw in ((".stdout", out), (".stderr", err)):
    path = Path(str(PREFIX) + extension)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o600)
record = {"argv": ARGV, "cwd": str(ROOT), "environment": {"PATH": "", "LC_ALL": "C"},
          "source": identity(METHOD.read_bytes()), "elapsed_seconds": elapsed,
          "exit_code": process.returncode, "timeout": timeout,
          "stdout": identity(out), "stderr": identity(err),
          "limits": {"timeout_seconds": 60, "address_space": 512 * 1024 * 1024,
                     "individual_file": 64 * 1024 * 1024},
          "scope": "ordinary saved-source data parser/oracle only", "subject_executions": 0,
          "compiler_executions": 0, "native_executions": 0, "guest_executions": 0}
path = Path(str(PREFIX) + ".execution.json")
with path.open("xb") as stream:
    stream.write((json.dumps(record, sort_keys=True, indent=2) + "\n").encode())
path.chmod(0o600)
print(json.dumps(record, sort_keys=True))
print(out.decode(), end="")
print(err.decode(), end="")
raise SystemExit(0 if process.returncode == 0 and not timeout else 1)
