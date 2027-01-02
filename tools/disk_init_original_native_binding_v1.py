#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the retained 101-object binder in its recorded source namespace.

The recursive verifier contains absolute source-path assertions.  A complete
runtime105 may therefore be consumed from another checkout, but its retained
native graph must still be verified by the original, byte-identical modules.
This adapter changes the import context only; the original report and binder
are passed through without rewriting paths or bypassing verification.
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
    raise SystemExit("Original native binding requires assertions")

MODULE = "disk_init_callback_dispatch_runtime_build_support"
RELATIVE = "tests/" + MODULE + ".py"
SCHEMA = "heptakernel.original-native-binding-reader.v1"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def pairs(items):
    value = {}
    for key, item in items:
        require(key not in value, "Duplicate reader JSON key: " + key)
        value[key] = item
    return value


def source_root(rows):
    require(RELATIVE in rows, "Original native verifier is absent from source receipts")
    verifier = rows[RELATIVE]
    root = Path(verifier["path"]).resolve(strict=True).parents[1]
    require(root / RELATIVE == Path(verifier["path"]), "Original verifier path is not canonical")
    for relative, row in rows.items():
        path = Path(relative)
        require(not path.is_absolute() and path.parts and ".." not in path.parts,
                "Original source key is not a canonical relative path")
        require(path.as_posix() == relative and root / path == Path(row["path"]),
                "Original source receipt belongs to another root")
        require(identity(root / path) == row, "Original source identity changed: " + relative)
    return root


# The child deliberately imports neither this adapter nor the current checkout.
# Its entire repository import context comes from the verified original receipt.
READER = r'''
import hashlib,importlib,json,sys
from pathlib import Path
assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
assert not sys.flags.optimize and __debug__
def require(ok,message):
    if not ok:raise ValueError(message)
def pairs(items):
    value={}
    for key,item in items:
        require(key not in value,'Duplicate reader JSON key')
        value[key]=item
    return value
def encoded(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def identity(path):
    path=Path(path).resolve(strict=True);raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
raw=sys.stdin.buffer.read();request=json.loads(raw,object_pairs_hook=pairs)
require(encoded(request)==raw,'Noncanonical original binding request')
root=Path(sys.argv[1]).resolve(strict=True)
require(str(root)==request['source_root'],'Original import root differs')
def verify_inputs():
    require(identity(sys.executable)==request['python'],'Original interpreter differs')
    for relative,row in request['source_inputs'].items():
        path=Path(relative)
        require(not path.is_absolute() and path.parts and '..' not in path.parts,'Invalid source key')
        require(path.as_posix()==relative and root/path==Path(row['path']),'Original source root differs')
        require(identity(root/path)==row,'Original source changed: '+relative)
    for name in ('linked','image'):
        require(identity(request[name]['path'])==request[name],'Linked image changed: '+name)
verify_inputs()
sys.path[:0]=[str(root/'tools'),str(root/'tests')]
module=importlib.import_module('disk_init_callback_dispatch_runtime_build_support')
require(Path(module.ROOT).resolve()==root,'Loaded another native verifier root')
require(identity(module.__file__)==request['source_inputs']['tests/disk_init_callback_dispatch_runtime_build_support.py'],
        'Loaded another native verifier')
built=request['native_report'];before=encoded(built)
binding=module.linked_binding(built,request['linked']['path'],request['image']['path'])
require(encoded(built)==before,'Original native report mutated during verification')
verify_inputs()
sys.stdout.buffer.write(encoded(binding))
'''


def linked_binding(baseline, built, linked, image, current_verifier):
    """Return the complete original binding and a deterministic readback receipt."""
    rows = baseline["source_inputs"]
    root = source_root(rows)
    by_path = {row["path"]: row for row in rows.values()}
    require(len(by_path) == len(rows), "Original source receipts contain duplicate paths")
    require(all(by_path.get(row["path"]) == row for row in built["source_inputs"].values()),
            "Native graph source is absent from original baseline receipts")
    current = identity(current_verifier)
    original = rows[RELATIVE]
    require(all(current[key] == original[key] for key in ("bytes", "sha256")),
            "Current and original native verifier bytes differ")
    python = identity(sys.executable)
    require(baseline["tools"]["python"] == python, "Original interpreter identity differs")
    request = dict(source_root=str(root), source_inputs=rows, native_report=built,
                   python=python, linked=identity(linked), image=identity(image))
    raw = encoded(request)
    environment = dict(PATH=os.defpath, LC_ALL="C", LANG="C",
                       TMPDIR=str(Path(tempfile.gettempdir()).resolve()))
    process = subprocess.run([python["path"], "-I", "-S", "-B", "-c", READER, str(root)],
                             input=raw, cwd=root, env=environment,
                             capture_output=True, timeout=7200)
    require(process.returncode == 0 and not process.stderr,
            "Original native linked binding failed (exit " + str(process.returncode) + "):\n" +
            process.stdout.decode("utf-8", errors="replace") + process.stderr.decode("utf-8", errors="replace"))
    binding = json.loads(process.stdout, object_pairs_hook=pairs)
    require(encoded(binding) == process.stdout, "Original binding output is not canonical")
    require(binding["total_native_object_count"] == 101 and
            [row["bits"] for row in binding["images"]] == [64, 32] and
            all(len(row["native"]) == 101 for row in binding["images"]),
            "Original binder did not retain all 101 objects in both images")
    require(source_root(rows) == root and identity(current_verifier) == current and
            identity(sys.executable) == python and encoded(request) == raw,
            "Original binding inputs changed")
    require(identity(linked) == request["linked"] and identity(image) == request["image"],
            "Linked image changed during original binding")
    receipt = dict(schema=SCHEMA, status="PASS", original_source_root=str(root),
                   original_verifier=original, current_verifier=current,
                   reader=identity(__file__), reader_code_sha256=sha(READER.encode()),
                   python=python, source_input_count=len(rows),
                   source_inputs_sha256=sha(encoded(rows)), native_report_sha256=sha(encoded(built)),
                   linked=request["linked"], image=request["image"],
                   stdin_sha256=sha(raw), stdout_sha256=sha(process.stdout),
                   stdout_bytes=len(process.stdout), stderr_sha256=sha(process.stderr),
                   exit_code=process.returncode, isolated_original_import_context=True,
                   complete_original_recursive_verifier=True, original_reports_rewritten=False,
                   new_hia_compiler_invocations=0, new_native_calls=0, new_guest_executions=0)
    return binding, receipt
