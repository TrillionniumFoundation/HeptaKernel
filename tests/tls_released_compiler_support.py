#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the original released TLS-call validator in its exact source context.

A release bundle keeps release-project/ beside producer/, because adding files
inside producer/ would change its immutable artifact inventory. No validator
assertion, source inventory, tool identity or released lock is weakened.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Released TLS producer validation requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import bootstrap_hia_tlscall as original
sha=lambda raw:hashlib.sha256(raw).hexdigest()
COMPILER_SHA='47bbf68b9567fb1884090dfefb5946c8d1fd14d240f5a9c57f20b72ec8a1edd4'


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))


def source_paths():
    return {Path(__file__).resolve(),Path(original.__file__).resolve(),original.LOCK}


def validate_tlscall(directory):
    directory=Path(directory).resolve()
    project=directory/'release-project';producer=directory/'producer'
    bundled=project.is_dir() or producer.is_dir()
    if bundled:
        assert project.is_dir() and producer.is_dir()
        project=project.resolve();producer=producer.resolve()
        assert project.parent==producer.parent==directory
        validator=project/'tools/bootstrap_hia_tlscall.py'
        release_lock=project/'compatibility/hia-tlscall/toolchain-lock.json'
        assert validator.read_bytes()==Path(original.__file__).read_bytes()
        assert release_lock.read_bytes()==original.LOCK.read_bytes()
    else:
        project=ROOT;producer=directory;validator=Path(original.__file__).resolve()
        release_lock=original.LOCK
    before=dict(validator=identity(validator),lock=identity(release_lock),
        report=identity(producer/'report.json'),compiler=identity(producer/'compiler'))
    assert before['compiler']['bytes']==890814 and before['compiler']['sha256']==COMPILER_SHA
    script=(
        'import sys,json,hashlib;from pathlib import Path\n'
        'project=Path(sys.argv[1]).resolve();directory=Path(sys.argv[2]).resolve()\n'
        'sys.path[:0]=[str(project/"tools"),str(project/"tests")]\n'
        'import bootstrap_hia_tlscall as validator\n'
        'assert Path(validator.__file__).resolve()==project/"tools/bootstrap_hia_tlscall.py"\n'
        'assert validator.ROOT.resolve()==project\n'
        'result=validator.validate_compiler(directory)\n'
        'print(json.dumps(result,sort_keys=True))\n')
    command=[sys.executable,'-I','-S','-B','-c',script,str(project),str(producer)]
    run=subprocess.run(command,capture_output=True,timeout=180)
    assert run.returncode==0 and not run.stderr,(run.returncode,run.stderr.decode(errors='replace'))
    qualification=json.loads(run.stdout)
    assert qualification['released'] is True and qualification['compiler_sha256']==COMPILER_SHA
    assert qualification['directory']==str(producer)
    assert qualification['runtime_qualified'] is False
    assert dict(validator=identity(validator),lock=identity(release_lock),
        report=identity(producer/'report.json'),compiler=identity(producer/'compiler'))==before
    return dict(schema='heptakernel.released-tlscall-source-context.v1',
        mode='isolated-release-project' if bundled else 'current-source-exact',
        compiler=before['compiler'],qualification=qualification,
        release_project=str(project),producer_directory=str(producer),
        original_validator=before['validator'],released_lock=before['lock'],
        qualification_report=before['report'],
        original_validation_assertions_executed=True,
        original_source_inventory_and_tools_verified=True,
        original_recursive_producer_artifact_inventory_verified=True,
        validator_or_lock_modified=False,current_runtime_source_used_as_release_source=not bundled,
        native_subject_executions=0,privileged_subject_executions=0)
