#!/usr/bin/python3
"""Static source identities, Python AST and original Make dry runs only."""
import ast
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Static source review requires assertions")
ROOT = Path("/tmp/heptakernel-a10c-atomic32-core-local-campaign-v1")
SOURCE = ROOT / "source"
FREEZE = ROOT / "source-freeze.json"
OUT = ROOT / "review/static-v1"
OUT.mkdir(parents=True, mode=0o700, exist_ok=False)

def identity(path):
    path = Path(path)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), mode=stat.S_IMODE(path.stat().st_mode),
                sha256=hashlib.sha256(raw).hexdigest(),
                git_blob_sha1=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

freeze = json.loads(FREEZE.read_bytes())
assert freeze["schema"] == "heptakernel.atomic32-core-local-source-freeze.v1"
identities = {}
syntax = []
for row in freeze["files"]:
    path = SOURCE / row["path"]
    actual = identity(path)
    assert all(actual[key] == row[key] for key in ("bytes", "mode", "sha256", "git_blob_sha1")), row["path"]
    identities[row["path"]] = actual
    if path.suffix == ".py":
        ast.parse(path.read_bytes(), filename=str(path))
        syntax.append(row["path"])
assert sorted(p.relative_to(SOURCE).as_posix() for p in SOURCE.rglob("*") if p.is_file()) == sorted(identities)
assert Path(sys.executable).resolve() == Path("/usr/bin/python3").resolve()
assert all(hasattr(fcntl, key) for key in ("F_SEAL_SEAL", "F_SEAL_SHRINK", "F_SEAL_GROW",
                                       "F_SEAL_WRITE", "F_GET_SEALS", "F_ADD_SEALS"))
provider = Path(freeze["provider_original_path"])
observed_provider = {}
for name, row in freeze["expected_provider"].items():
    actual = identity(provider / name)
    assert all(actual[key] == row[key] for key in ("bytes", "mode", "sha256", "git_blob_sha1"))
    observed_provider[name] = actual

campaign = ROOT / "campaign-r1"
assert not campaign.exists()
build = campaign / "atomic32-core/correct/build"
targets = ["check-linux-atomic32-core-v1-source",
           "build-linux-atomic32-core-v1",
           "native-linux-atomic32-core-v1"]
base = ["/usr/bin/make", "-n", "-f", "tools/linux_atomic32_core_v1.mk",
        "HIA_ATOMIC32_CORE_PYTHON=/usr/bin/python3",
        "HIA_ATOMIC32_CORE_COMPILER_DIR=" + str(campaign / "provider"),
        "HIA_ATOMIC32_CORE_QUALIFICATION_ROOT=" + str(campaign / "source"),
        "HIA_ATOMIC32_CORE_BUILD_OUTPUT=" + str(build),
        "HIA_ATOMIC32_CORE_BUILD_REPORT=" + str(build / "report.json"),
        "HIA_ATOMIC32_CORE_LIBRARY=" + str(build / "linux-atomic32-core.so"),
        "HIA_ATOMIC32_CORE_NATIVE_OUTPUT=" + str(campaign / "atomic32-core/correct/native")]
commands = []
for index, target in enumerate(targets):
    argv = base + [target]
    before = dict(argv=argv, cwd=str(SOURCE), environment={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"},
                  timeout_seconds=30, dry_run=True, subject_execution_requested=False)
    (OUT / ("make-%d.argv.json" % index)).write_text(json.dumps(before, sort_keys=True, indent=2) + "\n")
    result = subprocess.run(argv, cwd=SOURCE, env=before["environment"], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
    stdout, stderr = OUT / ("make-%d.stdout" % index), OUT / ("make-%d.stderr" % index)
    stdout.write_bytes(result.stdout)
    stderr.write_bytes(result.stderr)
    row = dict(**before, exit_code=result.returncode, stdout=identity(stdout), stderr=identity(stderr))
    commands.append(row)
    (OUT / ("make-%d.result.json" % index)).write_text(json.dumps(row, sort_keys=True, indent=2) + "\n")
    assert result.returncode == 0 and result.stderr == b""
    assert result.stdout.startswith(b"/usr/bin/python3 -I -S -B ")
    if index == 2:
        assert b"tests/test_linux_atomic32_core_v1.py" in result.stdout
        assert b"tools/build_linux_atomic32_core_v1.py" not in result.stdout
        assert b"tools/qualify_hia_kernel_cas32_v1.py" not in result.stdout
assert not campaign.exists()
for name, row in identities.items():
    assert identity(SOURCE / name) == row
report = dict(schema="heptakernel.atomic32-core-local-entry-static-review.v1", status="PASS",
              source_freeze=identity(FREEZE), source_files=identities,
              complete_source_inventory_count=len(identities), python_ast_files=syntax,
              native_make_does_not_implicitly_build=True, source_inputs_unchanged=True,
              planned_output_not_created=True, system_python=sys.executable, memfd_seal_constants_available=True,
              provider_identity_read_only=observed_provider, provider_full_admission_not_invoked=True,
              commands=commands, driver=identity(__file__),
              new_hia_compiler_invocations=0, new_c_compiler_invocations=0,
              new_native_subject_calls=0, new_provider_qualification_invocations=0, new_guest_executions=0)
path = OUT / "report.json"
path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
print(json.dumps(dict(status="PASS", report=identity(path), source_files=len(identities),
                     python_ast_files=len(syntax), make_dry_runs=len(commands),
                     native_subject_calls=0, hia_compiler_invocations=0, c_compiler_invocations=0), sort_keys=True))
