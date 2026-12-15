#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reread compile-only TLS timer evidence and bind it to exact clean Git sources."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS timer CI recording requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_tls_timer_build_support as component
import bootstrap_hia_kernel as kernel

SCHEMA = 'heptakernel.disk-init-tls-timer-compile-ci.v1'
WORKFLOW = ROOT / '.github/workflows/native-hia-tls-timer-compile.yml'
DOC = ROOT / 'docs/native-disk-init-tls-timer-compile-ci.md'
UPSTREAM = '565ee9bb13c06e6aaf748611747617379b76c4c2'
sha, identity, write_json = component.sha, component.identity, component.write_json


def run_git(git, directory, *arguments):
    result = subprocess.run([str(git), '-C', str(directory), *arguments],
                            capture_output=True, timeout=60)
    assert result.returncode == 0 and not result.stderr, (arguments, result.returncode, result.stderr)
    return result.stdout


def git_identity(git, directory):
    directory = Path(directory).resolve()
    assert Path(run_git(git,directory,'rev-parse','--show-toplevel').decode().strip()).resolve() == directory
    head = run_git(git,directory,'rev-parse','HEAD').decode().strip()
    tree = run_git(git,directory,'rev-parse','HEAD^{tree}').decode().strip()
    dirty = run_git(git,directory,'status','--porcelain','--untracked-files=all')
    assert dirty == b'', dict(directory=str(directory), dirty=dirty.decode(errors='replace'))
    assert re.fullmatch(r'[0-9a-f]{40}',head) and re.fullmatch(r'[0-9a-f]{40}',tree)
    return dict(path=str(directory), commit=head, tree=tree, worktree_clean=True)


def tree_blobs(git, directory):
    data = run_git(git,directory,'ls-tree','-rz','--full-tree','HEAD')
    rows = {}
    for value in data.split(b'\0'):
        if not value:
            continue
        header, path = value.split(b'\t',1)
        mode, kind, object_id = header.decode('ascii').split()
        name = path.decode('utf-8')
        assert name not in rows
        rows[name] = dict(mode=mode, type=kind, git_blob=object_id)
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--native-report', type=Path, required=True)
    ap.add_argument('--kernel-report', type=Path, required=True)
    ap.add_argument('--kernel-source', type=Path, required=True)
    ap.add_argument('--run-root', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args()
    output, run_root = a.output.resolve(), a.run_root.resolve()
    assert output.is_relative_to(run_root) and output != run_root
    output.mkdir(parents=True,exist_ok=False)
    git_name = shutil.which('git')
    assert git_name
    git = Path(git_name).resolve()
    git_before, python_before = identity(git), identity(Path(sys.executable).resolve())
    source_before = git_identity(git,ROOT)
    upstream_before = git_identity(git,a.kernel_source.resolve())
    assert upstream_before['commit'] == UPSTREAM
    expected_sha = os.environ.get('GITHUB_SHA')
    assert expected_sha and source_before['commit'] == expected_sha
    report_path, kernel_path = a.native_report.resolve(), a.kernel_report.resolve()
    assert report_path.is_relative_to(run_root) and kernel_path.is_relative_to(run_root)
    native_identity, kernel_identity = identity(report_path), identity(kernel_path)
    native = component.verify(report_path)
    assert native['schema'] == component.SCHEMA and native['status'] == 'COMPILED'
    assert native['scope'] == component.SCOPE
    qualification = kernel.validate_compiler(kernel_path.parent)
    upstream_report = json.loads(kernel_path.read_bytes())
    assert upstream_report['schema'] == 'heptakernel.hia-kernel-bootstrap.v1'
    assert upstream_report['status'] == 'PASS' and upstream_report['returncode'] == 0
    assert upstream_report['compiler'] == qualification == native['compiler_qualification']
    assert upstream_report['source'] == {key:upstream_before[key] for key in
        ('commit','tree','worktree_clean')}
    lock = json.loads(kernel.LOCK.read_bytes())
    assert lock['commit'] == UPSTREAM and lock['compiler_sha256'] == native['compiler']['sha256']
    assert upstream_report['command'] == [sys.executable,'-B',
        str(a.kernel_source.resolve() / lock['qualification_script']),
        '--output',str(kernel_path.parent)]
    assert Path(native['compiler']['path']).resolve() == kernel_path.parent / 'compiler-rebuilt-2'
    assert native['native_compiles'] == 2 and native['new_native_object_count'] == 1
    assert native['source_helpers_preserved'] == 5 and native['source_service_blocks_preserved'] == 9
    assert native['provider']['imports'] == native['provider']['relocations'] == 0
    assert native['provider']['source_sha256'] == component.SOURCE_SHA256
    assert not native['typed_record_created'] and native['raw_kernel_object']
    proof = native['stack']
    assert proof['schema'] == 'heptakernel.disk-init-tls-timer-component-stack.v1'
    assert proof['status'] == 'PASS' and proof['native_regions'] == 1
    assert proof['synchronous_call_bytes'] == proof['export_stack_bytes'] + 8
    assert proof['minimum_capacity_multiple'] == 3 and proof['additional_reserve_bytes'] == 4096
    assert proof['required_capacity_bytes'] == 3 * proof['synchronous_call_bytes'] + 4096 <= 65536
    assert proof['standalone_stack_bytes'] == 65536
    assert not proof['whole_image_stack_qualified']
    assert proof['provider_calls'] == proof['guest_boots'] == 0
    assert proof['checker']['sha256'] == component.STACK_SHA256
    stdout = {}
    for name in ('native-build','native-readback'):
        raw = (run_root / (name + '.stdout')).read_bytes()
        assert (run_root / (name + '.stderr')).read_bytes() == b''
        value = json.loads(raw)
        assert value['schema'] == component.SCHEMA and value['status'] == 'COMPILED'
        assert value['source_sha256'] == component.SOURCE_SHA256 and value['native_compiles'] == 2
        assert value['object_sha256'] == native['provider']['object_sha256']
        assert value['raw_object_sha256'] == native['provider']['native']['sha256']
        assert value['export_stack_bytes'] == proof['export_stack_bytes']
        assert value['standalone_required_bytes'] == proof['required_capacity_bytes']
        assert value['scope'] == component.SCOPE
        stdout[name] = dict(stdout=identity(run_root/(name+'.stdout')),
                           stderr=identity(run_root/(name+'.stderr')), summary=value)
    assert stdout['native-build']['summary'] == stdout['native-readback']['summary']
    inputs = component.source_paths()
    assert {str(path.relative_to(ROOT)) for path in inputs} == set(native['source_inputs'])
    assert {Path(__file__).resolve(),WORKFLOW,DOC} <= set(inputs)
    tree = tree_blobs(git,ROOT)
    bindings = {}
    for path in inputs:
        name = str(path.relative_to(ROOT))
        original = path.read_bytes()
        assert identity(path) == native['source_inputs'][name]
        assert (Path(native['output'])/'inputs'/name).read_bytes() == original
        assert identity(Path(native['output'])/'inputs'/name) == native['saved_inputs'][name]
        record = tree[name]
        assert record['type'] == 'blob' and record['mode'] in ('100644','100755')
        assert component.git_blob(original) == record['git_blob']
        bindings[name] = dict(**record,bytes=len(original),sha256=sha(original))
    source_receipt = dict(project=source_before,upstream=upstream_before,
        current_and_saved_source_bytes_equal=True, all_project_input_blobs_bound=True,
        source_count=len(bindings),inputs=bindings)
    write_json(output/'source-binding.json',source_receipt)
    assert component.verify(report_path) == native
    assert identity(report_path) == native_identity and identity(kernel_path) == kernel_identity
    assert git_identity(git,ROOT) == source_before
    assert git_identity(git,a.kernel_source.resolve()) == upstream_before
    assert identity(git) == git_before and identity(Path(sys.executable).resolve()) == python_before
    assert kernel.validate_compiler(kernel_path.parent) == qualification
    for path in inputs:
        assert identity(path) == native['source_inputs'][str(path.relative_to(ROOT))]
    manifest_path, final_path = output/'artifacts.json', output/'report.json'
    excluded = {manifest_path,final_path}
    manifest = {str(path.relative_to(run_root)):identity(path) for path in sorted(run_root.rglob('*'))
                if path.is_file() and path not in excluded}
    assert manifest and all(identity(row['path']) == row for row in manifest.values())
    write_json(manifest_path,manifest)
    report = dict(schema=SCHEMA,status='PASS',
        evidence_kind='fresh released-compiler build and static readback; no new timer execution',
        github=dict(repository=os.environ.get('GITHUB_REPOSITORY'),
            commit=expected_sha,ref=os.environ.get('GITHUB_REF'),run_id=os.environ.get('GITHUB_RUN_ID'),
            run_attempt=os.environ.get('GITHUB_RUN_ATTEMPT'),job=os.environ.get('GITHUB_JOB')),
        native_report=native_identity,kernel_bootstrap_report=kernel_identity,
        kernel_qualification=qualification,native_scope=native['scope'],
        source_binding=identity(output/'source-binding.json'),source_inputs=bindings,
        source_count=len(bindings),tools=dict(git=git_before,python=python_before,**{
            name:row for name,row in native['tools'].items() if name!='python'}),
        command_stdout_readback=stdout,
        native_compiles=2,original_kernel_bootstrap_execution_is_separate=True,
        new_native_object_count=1,public_export=component.EXPORT,
        native_object=native['provider']['native'],
        symbol_adapted_object=dict(path=native['provider']['path'],sha256=native['provider']['object_sha256']),
        symbol_adaptation=native['provider']['native_binding'],
        complete_static_link=native['static_link'],standalone_stack_receipt=proof,
        preserved_original_source_helpers=5,preserved_original_source_blocks=9,
        original_timer_source=identity(component.ORIGINAL),
        native_timer_provider_calls=0,privileged_host_calls=0,guest_boots=0,
        linked_image_loaded_on_host=False,ordinary_prelink_gate_claimed=False,
        whole_image_IRQ_stack_qualified=False,actual_GS_task_authority_qualified=False,
        full_callback_IF_exclusion_qualified=False,nonzero_SET_GS_timer_runtime_qualified=False,
        default158_qualified=False,runtime_qualified=False,full_linux_acceptance='HOLD',
        artifact_manifest=identity(manifest_path),artifact_count=len(manifest),
        all_sources_tools_objects_outputs_reread=True,complete_artifact_set_reread=True,
        source_and_upstream_worktrees_clean=True)
    assert report['native_report'] == identity(report_path)
    assert report['standalone_stack_receipt'] == native['stack']
    assert {str(path.relative_to(run_root)) for path in run_root.rglob('*')
            if path.is_file() and path not in excluded} == set(manifest)
    assert all(identity(row['path']) == row for row in manifest.values())
    assert identity(git) == git_before and identity(Path(sys.executable).resolve()) == python_before
    assert git_identity(git,ROOT) == source_before
    assert git_identity(git,a.kernel_source.resolve()) == upstream_before
    write_json(final_path,report)
    print(json.dumps(report,sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
