#!/usr/bin/env python3
"""Copy and bind already completed data-audit evidence; never run project code."""
from pathlib import Path
import base64
import difflib
import hashlib
import json
import re

ROOT = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
HERE = ROOT / 'mlock-saved-review-seal'
OUT = HERE / 'tree'
BASE = 'validation/brk-mlock-admission-source-model-8180/saved-data-review-01'
COMMIT = 'ffddc971549a7406ed16d7bdcf4b7b43ee735653'
WORKFLOW = '.github/workflows/brk-mlock-saved-model-review.yml'
READS = {}
ENTRIES = []

def need(value, message):
    if not value:
        raise ValueError(message)

def identity(raw):
    return {'bytes': len(raw), 'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(), 'sha256': hashlib.sha256(raw).hexdigest()}

def read(path):
    path = Path(path)
    raw = path.read_bytes()
    old = READS.setdefault(str(path), raw)
    need(old == raw, 'changed source while sealing: ' + str(path))
    return raw

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()

def put(path, raw, role):
    full = OUT / path
    full.parent.mkdir(parents=True, exist_ok=True)
    with full.open('xb') as stream:
        stream.write(raw)
    full.chmod(0o600)
    need(full.read_bytes() == raw, 'staged full-byte readback: ' + path)
    ENTRIES.append({'path': path, 'mode': '100644', 'type': 'blob', 'sha': identity(raw)['git_blob'], 'local_path': str(full), 'role': role, **identity(raw)})

def save_json(name, value, role):
    put(BASE + '/' + name, encoded(value), role)

def main():
    need(not OUT.exists(), 'fresh tree required')
    OUT.mkdir()
    local = read(ROOT / 'mlock-saved-model-independent-01/review.json')
    need(identity(local)['git_blob'] == '5ee197f1447f02f300b649049f06d7a95971f4c9', 'actual saved local report')
    review = json.loads(local)
    need(review['status'] == 'PASS' and review['final_input_files_reread'] == 32, 'completed local data audit')
    need(review['reviewer']['git_blob'] == 'd3221026b94350dc324115cfa51ac60d59318691', 'unchanged reviewer')
    need(review['scope_attribution']['original_attempts_and_source_returns'] == 2474, 'original count attribution')
    need(review['scope_attribution']['new_reviewer_HIA_entries'] == 0 and review['scope_attribution']['new_reviewer_compiler_linker_native_provider_library_guest_entries'] == 0, 'data-only scope')
    for path, expected in review['input_files'].items():
        need(identity(read(path)) == expected, 'original local audit input identity: ' + path)
    need(len(review['input_files']) == 32, 'complete local input inventory')
    stdout = read(ROOT / 'mlock-saved-model-review-work/review-01.stdout')
    stderr = read(ROOT / 'mlock-saved-model-review-work/review-01.stderr')
    summary = json.loads(stdout)
    need(summary['review'] == identity(local) and summary['status'] == 'PASS' and summary['cases_checked'] == 2474, 'saved local stdout')
    need(summary['new_HIA_calls'] == summary['new_native_calls'] == 0 and stderr == b'', 'local scope and empty stderr')
    put(BASE + '/independent-review.json', local, 'original completed local data-audit report, unmodified bytes')
    put(BASE + '/local-review.stdout', stdout, 'original local process stdout')
    put(BASE + '/local-review.stderr', stderr, 'original local process stderr')
    invocation = {
        'schema': 'heptakernel.saved-data-audit-local-invocation-attribution.v1',
        'record_kind': 'retrospective parent tool-observation attribution; not an original process receipt',
        'observed_by': '/root', 'tool_session_id': 36757, 'completion_observation': 'write_stdin returned exit code 0',
        'exit_code': 0, 'wall_time_seconds': None, 'wall_time_not_retained': True,
        'argv': ['python3', '-I', '-S', '-B', 'mlock-saved-model-review-work/review_saved_mlock_model.py', '--input-root', str(ROOT / 'brk-mlock-admission-source-work'), '--output', str(ROOT / 'mlock-saved-model-independent-01')],
        'cwd': str(ROOT), 'stdout_redirection': 'mlock-saved-model-review-work/review-01.stdout', 'stderr_redirection': 'mlock-saved-model-review-work/review-01.stderr',
        'reported_python_version': '3.12.16', 'executable_absolute_path_not_recorded': True,
        'reviewer': review['reviewer'], 'report': identity(local), 'stdout': identity(stdout), 'stderr': identity(stderr),
        'sealing_reran_reviewer': False, 'new_HIA_model_calls': 0, 'new_compiler_linker_native_provider_guest_calls': 0,
    }
    save_json('local-invocation.json', invocation, 'retrospective attribution of the already completed local command')
    failed_root = ROOT / 'mlock-saved-review-ci-failed-49953836877'
    names = ['job.log', 'invocation.json', 'restoration.json', 'review.stderr', 'review.stdout', 'runner-result.json']
    need({p.name for p in failed_root.iterdir()} == set(names), 'exact six retained CI files and no fabricated review')
    failed = {name: read(failed_root / name) for name in names}
    declarations, chunks, missing = {}, {}, []
    for line in failed['job.log'].decode().splitlines():
        match = re.search(r'\bHK_MLOCK_AUDIT_(FILE|PART|MISSING) (.*)$', line)
        if not match:
            continue
        kind, body = match.groups()
        if kind == 'FILE':
            row = json.loads(body)
            need(row['path'] not in declarations, 'duplicate log declaration')
            declarations[row['path']] = row
        elif kind == 'PART':
            name, index, data = body.split(' ', 2)
            bucket = chunks.setdefault(name, {})
            need(int(index) not in bucket, 'duplicate log part')
            bucket[int(index)] = data
        else:
            missing.append(body)
    need(set(declarations) == set(names) - {'job.log'}, 'five exported original files')
    need(set(chunks) == set(declarations) and missing == ['review/review.json'], 'missing review explicitly reported')
    for name, row in declarations.items():
        need(sorted(chunks[name]) == list(range(row['parts'])), 'complete sequential parts')
        text = ''.join(chunks[name][i] for i in range(row['parts']))
        raw = base64.b64decode(text, validate=True)
        need(base64.b64encode(raw).decode() == text, 'canonical base64')
        need(raw == failed[name], 'raw log export equals saved file: ' + name)
        need(identity(raw) == {k: row[k] for k in ['bytes', 'git_blob', 'sha256']}, 'log declared identity')
    ci_invocation = json.loads(failed['invocation.json'])
    ci_result = json.loads(failed['runner-result.json'])
    restoration = json.loads(failed['restoration.json'])
    need(ci_invocation['exit_code'] == 1 and ci_invocation['started'] is True, 'actual CI command failure')
    need(ci_invocation['stdout'] == identity(failed['review.stdout']) and ci_invocation['stderr'] == identity(failed['review.stderr']), 'actual CI streams')
    need(ci_result['status'] == 'FAILED' and ci_result['ci_commit'] == COMMIT and ci_result['ci_run_id'] == '49953836877', 'CI attribution')
    need(ci_result['reviewer_commands'] == [ci_invocation], 'one exact CI reviewer invocation')
    need('Python/3.11.18/' in ci_invocation['argv'][0], 'actual CI Python version')
    need(b'ValueError: original prefix AST selection fingerprint' in failed['review.stderr'], 'exact CI failure reason')
    need(len(restoration['files']) == 31 and restoration['status'] == 'PASS', 'CI restored inert input set')
    for name, raw in failed.items():
        put(BASE + '/ci-failed-49953836877/' + name, raw, 'original CI job log or exact log-exported file')
    api_raw = read(HERE / 'api-metadata.json')
    api = json.loads(api_raw)
    run = next(x for x in api['runs']['workflow_runs'] if x['id'] == 49953836877)
    job = next(x for x in api['jobs']['jobs'] if x['id'] == 153972029621)
    artifact = next(x for x in api['artifacts']['artifacts'] if x['id'] == 17072006528)
    need(run['status'] == job['status'] == 'completed' and run['conclusion'] == job['conclusion'] == 'failure', 'live API failure metadata')
    need(artifact['workflow_run']['head_sha'] == COMMIT, 'artifact exact source')
    put(BASE + '/ci-failed-49953836877/api-metadata.json', api_raw, 'structured API snapshot, not original HTTP response bytes')
    save_json('ci-failed-49953836877/missing-review.json', {
        'schema': 'heptakernel.saved-data-audit-missing-output.v1', 'run_id': 49953836877, 'job_id': 153972029621, 'source_commit': COMMIT,
        'missing_path': 'review/review.json', 'observed_missing_marker': 'HK_MLOCK_AUDIT_MISSING review/review.json',
        'status': 'FAILED_AT_UNCHANGED_AST_FINGERPRINT_GATE', 'review_report_created': False,
        'preserved_exported_files': 5, 'job_log': identity(failed['job.log']), 'five_original_files_verified_against_complete_log_exports': True,
        'artifact_metadata': artifact, 'artifact_archive_downloaded_by_this_seal': False,
        'no_success_claim_for_failed_run': True,
    }, 'explicit absent report and failure attribution')
    diagnostic = read(ROOT / 'mlock-review-python-compatibility-01/report.json')
    selected_ast = read(ROOT / 'mlock-review-python-compatibility-01/selected-ast.txt')
    diag = json.loads(diagnostic)
    expected_ast = '05cb7b50e4226f207e332e22b265d1ff94bbcff867d33c39b0cb44ce369e70e5'
    need(diag['status'] == 'PASS' and diag['python'].startswith('3.12.16 '), 'saved current-Python diagnostic')
    need(diag['AST_dump_bytes'] == len(selected_ast) == 42416 and diag['AST_dump_sha256'] == hashlib.sha256(selected_ast).hexdigest() == expected_ast, 'saved complete selected AST')
    need(diag['historical_interpreter_version_proved'] is False and diag['original_gate_changed'] is False, 'honest version boundary')
    need(diag['input']['git_blob'] == '0806789525a18f522a9d1ee62b5c33a820eb420c', 'exact original prefix source')
    for name, raw in [('report.json', diagnostic), ('selected-ast.txt', selected_ast)]:
        put(BASE + '/python-compatibility-01/' + name, raw, 'original saved static Python AST diagnostic')
    old = read(HERE / 'baseline-workflow.yml')
    need(identity(old)['git_blob'] == '6be2943718e856d3a98dfb13c120f1d9a148c7ac', 'exact committed baseline workflow')
    need(old.count(b'3.11') == 2 and b'3.12' not in old, 'exact two version occurrences')
    new = old.replace(b'Python 3.11 AST representation', b'Python 3.12 AST representation').replace(b'python-version: "3.11"', b'python-version: "3.12"')
    need(new.replace(b'3.12', b'3.11') == old, 'complete workflow inverse equality')
    changes = [(i + 1, a.decode(), b.decode()) for i, (a, b) in enumerate(zip(old.splitlines(), new.splitlines())) if a != b]
    need(len(changes) == 2 and len(old) == len(new), 'only two equal-length workflow lines changed')
    patch = ''.join(difflib.unified_diff(old.decode().splitlines(True), new.decode().splitlines(True), fromfile=COMMIT + '/' + WORKFLOW, tofile=WORKFLOW)).encode()
    put(WORKFLOW, new, 'only explicit Python selector and step name changed')
    put(BASE + '/workflow-python311.original.yml', old, 'exact original failed-CI workflow')
    put(BASE + '/workflow-version-delta.patch', patch, 'complete workflow diff')
    save_json('workflow-delta-review.json', {
        'schema': 'heptakernel.saved-data-audit-workflow-version-delta.v1', 'status': 'STATIC_DIFF_PASS',
        'base_commit': COMMIT, 'path': WORKFLOW, 'old': identity(old), 'new': identity(new), 'changed_lines': changes,
        'inverse_substitution_restores_complete_original': True, 'runner_reviewer_hash_gate_unchanged': True,
        'setup_python_action_unchanged': 'a26af69be951a213d495a4c3e4e4022e16d87065',
        'runner': 'ubuntu-24.04', 'reviewer_git_blob': 'd3221026b94350dc324115cfa51ac60d59318691',
        'launcher_git_blob': 'c36150c9f8c86a43b28ba8f20cfaf00f42b32e58', 'manifest_git_blob': 'e382e7206dca37ac0f45fc5a4d5c62d9966af2e2',
        'unchanged_expected_ast_sha256': expected_ast, 'actual_current_diagnostic_python': '3.12.16',
        'historical_model_interpreter_version_proved': False, 'new_workflow_executed_by_this_seal': False,
        'diagnostic': identity(diagnostic), 'complete_selected_ast': identity(selected_ast),
    }, 'independent byte-level scope review of the two-line workflow change')
    document = """# Saved brk mlock model: independent data audit and Python selection

The frozen data reviewer `d3221026b94350dc324115cfa51ac60d59318691` completed a local audit of the existing 2,474-case source-model transcript. Its original 25,348-byte report is preserved as `validation/brk-mlock-admission-source-model-8180/saved-data-review-01/independent-review.json`, together with the original stdout and empty stderr. This run added zero HIA-model, compiler, linker, emitted-subject, provider, library or guest calls. The original model report, complete compressed transcript and original delivery manifest are unchanged.

The data reviewer independently reconstructs the finite fixture inventory and integer expectations, checks saved complete-before allocation and guard bytes, validates saved after identities/equality observations, and checks operation/call/CFG conservation. It verified 32 input files and all 2,474 existing rows: 739 retained-prefix cases and 1,735 additional cases. The raw report records 101,726,402 compared root bytes and 316,224 redzone bytes in the original campaign. Those numbers describe the saved campaign, not newly interpreted HIA calls.

The transcript contains complete before bytes and after identity/equality observations; it is not a second complete after-hex transcript. Per-case ordered access-event digests are preserved and format-checked, not independently replayed. Finite coverage does not establish native behavior, authenticated process/MM ownership, physical capacity, placement, runtime activation or full Linux compatibility. Full-system acceptance remains HOLD.

## First CI attempt

[Run 49953836877](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49953836877), job `153972029621`, used exact source `ffddc971549a7406ed16d7bdcf4b7b43ee735653` and Python 3.11.18. The one data-review child exited 1 at the unchanged original-prefix AST fingerprint gate. This is a Python AST representation mismatch, not evidence that the HIA source or original 2,474-case campaign failed. The artifact upload succeeded, producing artifact `17072006528`.

The original job log and all five exported files are retained under `saved-data-review-01/ci-failed-49953836877/`. Each exported file was reassembled from every canonical base64 log part and compared byte for byte with the saved raw file, including both empty stdout and the original failure stderr. The log explicitly reports `review/review.json` missing. No review report or PASS result was fabricated for this failed attempt. The API metadata snapshot is separately labeled; this sealing step did not download or claim independent byte verification of the entire artifact ZIP.

## Explicit Python 3.12 selection

An already completed, static AST diagnostic using the current Python 3.12.16 reproduced the original recorded 13-node selection digest `05cb7b50e4226f207e332e22b265d1ff94bbcff867d33c39b0cb44ce369e70e5` from exact prefix source `0806789525a18f522a9d1ee62b5c33a820eb420c`. Its original report and complete 42,416-byte selected-AST text are retained under `saved-data-review-01/python-compatibility-01/`.

This observation proves compatibility of the current Python 3.12.16 AST representation with that frozen gate. It does not prove the interpreter version used for the original model campaign. The local successful reviewer command is attributed separately from the parent's observed tool session; its invocation note is retrospective, not a fabricated original process receipt or timestamp.

The workflow change replaces only two `3.11` strings with `3.12`: the step name and `python-version` value. The complete inverse substitution restores the original workflow bytes. The pinned setup-python action, Ubuntu runner, reviewer, launcher, manifest, source hashes, AST digest gate, branch/path triggers, permissions, command and artifact upload remain unchanged. This batch does not claim a successful new CI run or trigger a rerun itself.

The additive delivery manifest binds every file in this batch. Sealing only reads, copies, hashes and parses ordinary data; it does not rerun the model or reviewer.
"""
    put('docs/disk-init-brk-mlock-saved-model-review.md', document.encode(), 'additive evidence and scope explanation')
    put(BASE + '/seal_saved_review.py', read(Path(__file__)), 'pure file/data sealing method; no project-module execution')
    for path, raw in READS.items():
        need(Path(path).read_bytes() == raw, 'final original input full-byte reread: ' + path)
    save_json('sealing-review.json', {
        'schema': 'heptakernel.saved-data-review-evidence-seal.v1', 'status': 'PASS',
        'new_model_or_reviewer_executions': 0, 'compiler_linker_subject_provider_library_guest_executions': 0,
        'local_original_audit_report': identity(local), 'original_audit_inputs_rehashed': 32,
        'failed_CI_log_export_files_verified': 5, 'failed_CI_missing_review_recorded': True,
        'all_original_input_bytes_reread': True, 'original_input_paths': {p: identity(b) for p, b in sorted(READS.items())},
        'workflow_only_two_version_strings_changed': True, 'historical_model_python_version_proved': False,
        'artifact_zip_independently_verified_by_this_seal': False,
    }, 'independent data-only sealing receipt')
    manifest = {
        'schema': 'heptakernel.brk-mlock-saved-data-review-additive-delivery.v1',
        'status': 'LOCAL_FULL_BYTE_SEAL_PASS_REMOTE_BLOB_READBACK_PENDING',
        'original_model_report_unchanged': '14159d9a481ea2159941e28c411a50c05fd4384b',
        'original_model_delivery_unchanged': '9d342c3c21afbb45bb7b10a8c43b53c446c24fce',
        'original_model_source_returns': 2474, 'additional_HIA_model_calls': 0,
        'local_data_audit_status': 'PASS', 'first_CI_status': 'failure', 'next_workflow_execution_not_claimed': True,
        'files': ENTRIES.copy(), 'file_count_excluding_this_manifest': len(ENTRIES),
        'new_refs_or_workflows_triggered_by_this_seal': False,
    }
    save_json('delivery.json', manifest, 'additive delivery manifest; original campaign manifest unchanged')
    for row in ENTRIES:
        need(identity(Path(row['local_path']).read_bytes()) == {k: row[k] for k in ['bytes','git_blob','sha256']}, 'final staged file readback')
    ready = {'schema': 'heptakernel.ready-tree-local-byte-verification.v1', 'status': 'LOCAL_PASS_REMOTE_READBACK_PENDING', 'tree': ENTRIES, 'entry_count': len(ENTRIES)}
    target = HERE / 'ready-tree.local.json'
    with target.open('xb') as stream:
        stream.write(encoded(ready))
    print(json.dumps({'status': 'PASS', 'entries': len(ENTRIES), 'staged_bytes': sum(x['bytes'] for x in ENTRIES), 'manifest': identity(encoded(manifest)), 'workflow': identity(new), 'ready': str(target)}, sort_keys=True))

if __name__ == '__main__':
    main()
