# SPDX-License-Identifier: GPL-2.0-only
"""Pure source and local library byte inventory; no candidate entry or process."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

ROOT = Path("/tmp/heptakernel-8180-boot101-saved-review")
SOURCES = ROOT / "source-root"
CATALOG = ROOT / "source-catalog.json"
PRIOR_PLAN = Path("/workspace/scratch/8180d1087e74/ci8-saved-recovery-01/original-files/complete/preparation/actual-stack13-plan.json")

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read(path):
    actual = path.resolve(strict=True)
    a = actual.stat()
    assert stat.S_ISREG(a.st_mode) and a.st_size <= 64 * 1024 * 1024
    raw = actual.read_bytes()
    b = actual.stat()
    assert (a.st_dev,a.st_ino,a.st_mode,a.st_size,a.st_mtime_ns,a.st_ctime_ns) == (b.st_dev,b.st_ino,b.st_mode,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
    return raw, actual, stat.S_IMODE(b.st_mode)

catalog = json.loads(CATALOG.read_bytes())
sources = []
for row in catalog["sources"] + [catalog["enclosing"],catalog["suffix_observer"]]:
    path = SOURCES / row["path"]
    raw, canonical, mode = read(path)
    expected = {k:row[k] for k in ("bytes","sha256","git_blob")}
    assert identity(raw) == expected and canonical == path
    # These are review-owned source copies, not original saved output.
    path.chmod(0o600)
    sources.append({"path": row["path"], **expected, "mode": 0o600})
plan = json.loads(PRIOR_PLAN.read_bytes())
libraries = []
for role,row in plan["files"].items():
    if not role.startswith("library/"):
        continue
    name = role.split("/",1)[1]
    supplied = Path("/usr/lib/x86_64-linux-gnu") / name
    record = {"role": role, "expected": {k:row[k] for k in ("bytes","sha256","git_blob")},
              "supplied_path": str(supplied)}
    try:
        raw, canonical, mode = read(supplied)
        record.update({"canonical_path": str(canonical), "mode": mode,
                       "identity": identity(raw), "whole_expected_bytes_equal": identity(raw) == record["expected"]})
    except (OSError,AssertionError) as error:
        record["read_error"] = {"type": type(error).__name__, "message": str(error)}
    libraries.append(record)
tool_path = Path("/usr/bin/x86_64-linux-gnu-objdump")
raw, canonical, mode = read(tool_path)
tool = {"supplied_path": str(tool_path), "canonical_path": str(canonical), "mode": mode, **identity(raw)}
assert tool["git_blob"] == "adf9d6cfa9d6d590a505ed5f842327a0b0a90209"
report = {
    "schema": "heptakernel.vm-account-caller-local-source-environment-read.v1",
    "status": "COMPLETE_READONLY_BYTE_INVENTORY",
    "source_catalog": identity(CATALOG.read_bytes()),
    "source_roles": sources, "fixed_helper_source_count": 36,
    "fixed_helper_source_bytes": sum(r["bytes"] for r in sources[:36]),
    "original_prior_plan": identity(PRIOR_PLAN.read_bytes()),
    "tool": tool, "libraries": libraries,
    "all_nine_local_library_bytes_match": len(libraries) == 9 and all(r.get("whole_expected_bytes_equal") for r in libraries),
    "actual_dynamic_loader_resolution": None,
    "candidate_module_loads": 0, "objdump_processes": 0,
    "Analyzer_calls": 0, "original_prove_calls": 0,
    "guest_or_native_entries": 0,
    "actual_boot101": None,
    "local_python": {"executable": sys.executable, "version": sys.version, "optimize": sys.flags.optimize}
}
out = ROOT / "local-source-environment-read.json"
with out.open("xb") as stream:
    os.chmod(out,0o600)
    stream.write((json.dumps(report,sort_keys=True,indent=2)+"\n").encode())
print(json.dumps({"status": report["status"], "report": identity(out.read_bytes()),
                  "all_nine_local_library_bytes_match": report["all_nine_local_library_bytes_match"],
                  "candidate_calls": 0},sort_keys=True))
