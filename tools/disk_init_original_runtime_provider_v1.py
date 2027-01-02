#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read runtime105 through its unchanged provider in the recorded source root.

Build receipts bind their original absolute source paths.  A consumer in a
different checkout must not import the current runtime104 or native reader
while constructing the original runtime105 view.  This boundary runs the
complete original provider in a separate Python process, checks every input
before and after, and leaves reports and historical clock values unchanged.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

if sys.flags.optimize or not __debug__:
    raise SystemExit("Original runtime provider requires assertions")

SCHEMA = "heptakernel.original-runtime105-provider-reader.v1"
BUILD_SCHEMA = "heptakernel.disk-init-user-entry-runtime-build.v1"
VIEW_SCHEMA = "heptakernel.disk-init-user-entry-runtime-provider.v1"
MODULE = "disk_init_user_entry_runtime_provider_v1"
PROVIDER = "tools/" + MODULE + ".py"
BUILDER = "tools/build_disk_init_user_entry_runtime_v1.py"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "Duplicate provider JSON key: " + key)
        result[key] = value
    return result


def constant(value):
    raise ValueError("Non-finite provider JSON value: " + value)


def read_json(raw):
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def identity(path):
    path = Path(path).resolve(strict=True)
    require(path.is_file(), "Provider input is not a regular file")
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def source_root(rows):
    require(type(rows) is dict and BUILDER in rows, "Original runtime105 reader is absent")
    original = rows[BUILDER]
    root = Path(original["path"]).resolve(strict=True).parents[1]
    seen = set()
    for relative, row in rows.items():
        path = Path(relative)
        require(not path.is_absolute() and path.parts and ".." not in path.parts and
                path.as_posix() == relative, "Invalid original source-relative path")
        require(root / path == Path(row["path"]), "Original source belongs to another root")
        require(row["path"] not in seen, "Duplicate original source path")
        seen.add(row["path"])
        require(identity(root / path) == row, "Original source identity changed: " + relative)
    return root


# No import from this consumer checkout enters the child.  The original provider
# may be an admitted consumer outside the historical build-source closure; its
# complete bytes must then match the current provider and are bound separately.
READER = r'''
import hashlib,importlib,json,sys
from pathlib import Path
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
assert not sys.flags.optimize and __debug__
def require(ok,message):
    if not ok:raise ValueError(message)
def pairs(items):
    result={}
    for key,value in items:
        require(key not in result,'Duplicate provider JSON key')
        result[key]=value
    return result
def constant(value):raise ValueError('Non-finite provider JSON value')
def read_json(raw):return json.loads(raw,object_pairs_hook=pairs,parse_constant=constant)
def encoded(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def identity(path):
    path=Path(path).resolve(strict=True);raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
raw=sys.stdin.buffer.read();request=read_json(raw)
require(encoded(request)==raw,'Noncanonical original provider request')
root=Path(sys.argv[1]).resolve(strict=True)
require(str(root)==request['source_root'],'Original provider root differs')
allowed={row['path']:row for row in request['source_inputs'].values()}
allowed[request['provider']['path']]=request['provider']
def verify_inputs():
    require(identity(sys.executable)==request['python'],'Original interpreter changed')
    for relative,row in request['source_inputs'].items():
        path=Path(relative)
        require(not path.is_absolute() and path.parts and '..' not in path.parts and
                path.as_posix()==relative,'Invalid original source key')
        require(root/path==Path(row['path']),'Original source root differs')
        require(identity(root/path)==row,'Original source changed: '+relative)
    require(identity(root/request['provider_relative'])==request['provider'],'Original provider changed')
    for key in ('source_report','baseline_report','linked','image'):
        require(identity(request[key]['path'])==request[key],'Original input changed: '+key)
verify_inputs()
sys.path[:0]=[str(root/'tools'),str(root/'tests')]
module=importlib.import_module(request['module'])
require(Path(module.ROOT).resolve()==root,'Loaded another provider source root')
require(identity(module.__file__)==request['provider'],'Loaded another original provider')
require(identity(module.composition.__file__)==request['source_inputs'][request['builder_relative']],
        'Loaded another runtime105 builder')
view=module.verify(request['source_report']['path'])
verify_inputs()
imported={}
for name,module in tuple(sys.modules.items()):
    filename=getattr(module,'__file__',None)
    if filename:
        path=Path(filename).resolve()
        if path.is_relative_to(root):
            actual=identity(path)
            require(allowed.get(str(path))==actual,'Unbound original repository import: '+name)
            imported[str(path)]=actual
sys.stdout.buffer.write(encoded(dict(view=view,repository_imports=imported)))
'''


def provider_view(report_path, current_provider):
    """Return the original runtime105 view and deterministic readback evidence."""
    path = Path(report_path).resolve(strict=True)
    report_identity = identity(path)
    built = read_json(path.read_bytes())
    require(built["schema"] == BUILD_SCHEMA and built["status"] == "BUILT" and
            built["native_linked_object_count"] == 105, "Need the original runtime105 build")
    require(built["runtime_qualified"] is False and built["default_runtime_installed"] is False and
            built["full_linux_acceptance"] == "HOLD", "Original runtime105 build scope differs")
    require(all(type(built[name]) is int and built[name] == 0 for name in
                ("hia_compiler_invocations", "new_native_calls", "guest_executions")),
            "Original build has unexpected execution claims")
    require(identity(built["baseline_report"]["path"]) == built["baseline_report"],
            "Original runtime104 report identity changed")
    rows = built["source_inputs"]
    root = source_root(rows)
    current = identity(current_provider)
    original = identity(root / PROVIDER)
    require(all(current[key] == original[key] for key in ("bytes", "sha256")),
            "Current and original provider bytes differ")
    require(PROVIDER not in rows or rows[PROVIDER] == original,
            "Provider disagrees with original source receipt")
    python = identity(sys.executable)
    require(built["tools"]["python"] == python, "Original interpreter identity differs")
    images = {key: built["executable"][key] for key in ("linked", "image")}
    for key, row in images.items():
        require(identity(row["path"]) == row, "Original image identity changed: " + key)
    historical = built["executable"]["image_frozen_monotonic_ns"]
    require(type(historical) is int and historical > 0, "Missing historical image timestamp")
    request = dict(source_root=str(root), source_inputs=rows, source_report=report_identity,
                   provider=original, provider_relative=PROVIDER, builder_relative=BUILDER,
                   baseline_report=built["baseline_report"],
                   module=MODULE, python=python, **images)
    raw = encoded(request)
    scratch_root = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
    require(scratch_root.is_absolute() and scratch_root.is_dir(),
            "No absolute temporary directory for original provider")
    with tempfile.TemporaryDirectory(prefix="hia-original-provider105-", dir=scratch_root) as directory:
        environment = dict(PATH=os.defpath, LC_ALL="C", LANG="C", TMPDIR=directory)
        process = subprocess.run([python["path"], "-I", "-S", "-B", "-c", READER, str(root)],
                                 input=raw, cwd=root, env=environment, capture_output=True, timeout=7200)
    require(process.returncode == 0 and not process.stderr,
            "Original runtime105 provider failed (exit " + str(process.returncode) + "):\n" +
            process.stdout.decode("utf-8", errors="replace") +
            process.stderr.decode("utf-8", errors="replace"))
    response = read_json(process.stdout)
    require(encoded(response) == process.stdout and set(response) == {"view", "repository_imports"},
            "Original provider output is not a canonical response")
    view = response["view"]
    require(view["schema"] == VIEW_SCHEMA and view["provider"] == "initial-user-entry-105" and
            view["status"] == "BUILT" and view["native_linked_object_count"] == 105,
            "Original provider returned another runtime")
    require(view["runtime_qualified"] is False and view["guest_executions"] == 0 and
            view["default_runtime_installed"] is False and view["full_linux_acceptance"] == "HOLD",
            "Original provider changed the qualification scope")
    require(view["source_report"] == report_identity and view["source_inputs"] == rows and
            view["executable"] == built["executable"] and
            view["retained_baseline_report"] == built["baseline_report"] and
            view["image_frozen_monotonic_ns"] == historical and "execution_clock" not in view,
            "Original provider changed its source, image, or historical clock")
    require(view["native"]["linked_object_count"] == 105 and
            view["native"]["object_paths"] == built["inventory_extension"]["object_paths"] and
            view["native"]["object_sha256"] == built["inventory_extension"]["object_sha256"],
            "Original provider changed the native object inventory")
    allowed = {row["path"]: row for row in rows.values()}
    allowed[original["path"]] = original
    imported = response["repository_imports"]
    require(type(imported) is dict and imported.get(original["path"]) == original and
            imported.get(rows[BUILDER]["path"]) == rows[BUILDER],
            "Original provider import evidence is incomplete")
    for name, row in imported.items():
        require(allowed.get(row["path"]) == row and identity(row["path"]) == row,
                "Original imported source changed: " + name)
    require(source_root(rows) == root and identity(root / PROVIDER) == original and
            identity(current_provider) == current and identity(sys.executable) == python and
            identity(path) == report_identity and
            identity(built["baseline_report"]["path"]) == built["baseline_report"] and encoded(request) == raw,
            "Original provider inputs changed during readback")
    for key, row in images.items():
        require(identity(row["path"]) == row, "Original image changed during readback: " + key)
    receipt = dict(schema=SCHEMA, status="PASS", original_source_root=str(root),
        source_report=report_identity, original_provider=original, current_provider=current,
        original_builder=rows[BUILDER], reader=identity(__file__), reader_code_sha256=sha(READER.encode()),
        python=python, source_input_count=len(rows), source_inputs_sha256=sha(encoded(rows)),
        provider_in_build_source_inputs=PROVIDER in rows, provider_content_matches_current=True,
        repository_imports=imported, linked=images["linked"], image=images["image"],
        historical_image_frozen_monotonic_ns=historical, verified_provider_view_sha256=sha(encoded(view)),
        stdin_sha256=sha(raw), stdout_sha256=sha(process.stdout), stdout_bytes=len(process.stdout),
        stderr_sha256=sha(process.stderr), exit_code=process.returncode,
        isolated_original_import_context=True, complete_original_recursive_provider=True,
        original_reports_rewritten=False, historical_timestamps_rewritten=False,
        new_guest_executions=0)
    return view, receipt
