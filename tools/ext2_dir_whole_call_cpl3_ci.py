#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify the additive whole-call CPL3 workflow and its complete source closure.

The seven published compiler profiles, original terminal preparation, runtime
restoration, command recorder, source readback and evidence archiver are reused
from the existing independently checked CPL3 workflow.  The complete new
workflow has an exact derivation; no old workflow or validator is modified.
"""
from __future__ import annotations

import argparse
import importlib
import json
from pathlib import Path
import shlex
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]
import ext2_dir_cpl3_ci as previous

WORKFLOW = ROOT/'.github/workflows/native-ext2-dir-whole-call-cpl3.yml'
PREFIX = 'build/ext2-dir-whole-call-cpl3-ci'
OLD_NAME, NEW_NAME = 'ext2-dir-cpl3', 'ext2-dir-whole-call-cpl3'
CONTROL_STEP = '''      - name: Reject saved whole-call capture, user return and cross-batch trace corruption
        run: |
          bash build/ext2-dir-whole-call-cpl3-ci/run-stage.sh cpl3-observer-controls 900 \\
            python3 -I -S -B tests/test_ext2_dir_whole_call_cpl3_controls.py \\
              --report build/ext2-dir-whole-call-cpl3-ci/native/report.json \\
              --output build/ext2-dir-whole-call-cpl3-ci/observer-controls
'''


def retarget(text):
    return text.replace(OLD_NAME, NEW_NAME)


def authored_workflow():
    """Explicit subject substitutions over the complete unchanged predecessor."""
    original = previous.WORKFLOW.read_text()
    previous.check_contract(original)
    text = retarget(original)
    changes = (
        ('name: Native ext2 directory CPL3 copyout',
         'name: Native ext2 directory whole-call CPL3 copyout'),
        ('  native-directory-cpl3:', '  native-directory-whole-call-cpl3:'),
        ('docs/native-ext2-dir-whole-call-cpl3-ci.md',
         'docs/native-ext2-dir-whole-call-cpl3.md'),
        ('import ext2_dir_cpl3_ci as ci', 'import ext2_dir_whole_call_cpl3_ci as ci'),
        ('tools/ext2_dir_cpl3_ci.py', 'tools/ext2_dir_whole_call_cpl3_ci.py'),
        ('tests/ext2_dir_owned_count_budget_cpl3_build.py',
         'tests/ext2_dir_whole_call_cpl3_build.py'),
        ('tests/test_ext2_dir_owned_count_budget_cpl3.py',
         'tests/test_ext2_dir_whole_call_cpl3.py'),
        ('Execute eight bounded count families through real CPL3 on PC and Q35',
         'Execute ten whole-call families through real CPL3 on PC and Q35'),
    )
    for old, new in changes:
        assert old in text, old
        text = text.replace(old, new)
    native_output = '              --output '+PREFIX+'/native\n'
    assert text.count(native_output) == 1
    text = text.replace(native_output, '              --boards pc q35 \\\n'+native_output)
    marker = '      - name: Recheck complete source and fixed repository identities after all stages\n'
    assert text.count(marker) == 1
    return text.replace(marker, CONTROL_STEP+marker)


def program(name, text=None):
    target = WORKFLOW.read_text() if text is None else text
    title, opener, delimiter = previous.PROGRAMS[name]
    step = previous.steps(target)[title]
    return previous.heredoc(previous.body(step), retarget(opener), delimiter)


def check_contract(text=None):
    target = WORKFLOW.read_text() if text is None else text
    expected = authored_workflow()
    assert target == expected, 'complete whole-call workflow derivation'
    old_steps, new_steps = previous.steps(previous.WORKFLOW.read_text()), previous.steps(target)
    retained = {}
    for key in ('logger', 'qemu', 'readback', 'archive'):
        original = previous.program(key)
        current = program(key, target)
        assert current.replace(NEW_NAME, OLD_NAME) == original, (key, 'complete original inverse')
        retained[key] = dict(original_bytes=len(original.encode()),
            original_sha256=previous.sha(original.encode()),
            derived_bytes=len(current.encode()), derived_sha256=previous.sha(current.encode()),
            complete_inverse=True)
    for title in (
        'Check out the exact kernel sources',
        'Check out the released Core authoring tree',
        'Check out the released Kernel authoring tree',
        'Prepare ten fresh original CPL3 terminal compilations',
        'Retain the fully checked archive and its readback',
        'Retain raw partial evidence if complete archival failed'):
        assert new_steps[title] == retarget(old_steps[title]), title
    commands = []
    for title, step in new_steps.items():
        if '        run: |\n' not in step:
            continue
        body = previous.body(step)
        if not body.startswith('bash '+PREFIX+'/run-stage.sh '):
            continue
        argv = shlex.split(body.replace('\\\n', ' '))
        assert argv[:2] == ['bash', PREFIX+'/run-stage.sh']
        assert argv[4:8] == ['python3', '-I', '-S', '-B']
        assert '--candidate' not in argv and '--qualification-only' not in argv
        flags = {value for value in argv[9:] if value.startswith('--')}
        assert flags <= previous.literal_flags(ROOT/argv[8]), (argv[8], flags)
        commands.append(dict(title=title, stage=argv[2], timeout_seconds=int(argv[3]), argv=argv[4:]))
    producers = [row for row in commands if Path(row['argv'][4]).stem in previous.PRODUCERS]
    assert len(producers) == 7
    assert {Path(row['argv'][4]).stem for row in producers} == set(previous.PRODUCERS)
    for row in producers:
        title = row['title']
        assert new_steps[title] == retarget(old_steps[title]), ('unchanged locked profile', title)
    by_stage = {row['stage']: row for row in commands}
    native = by_stage['cpl3-guests']['argv']
    assert native[4] == 'tests/test_ext2_dir_whole_call_cpl3.py'
    assert native[native.index('--boards')+1:native.index('--boards')+3] == ['pc', 'q35']
    assert '--cases' not in native
    assert by_stage['cpl3-saved']['argv'][4] == 'tests/test_ext2_dir_whole_call_cpl3.py'
    assert '--verify-only' in by_stage['cpl3-saved']['argv']
    assert by_stage['cpl3-observer-controls']['argv'][4] == 'tests/test_ext2_dir_whole_call_cpl3_controls.py'
    assert list(by_stage).index('cpl3-guests') < list(by_stage).index('cpl3-saved') < list(by_stage).index('cpl3-observer-controls')
    assert 'sources = set(ci.source_paths())' in new_steps['Capture exact source, lock and host-tool identities']
    return dict(schema='heptakernel.ext2-dir-whole-call-cpl3-ci-contract.v1',
        predecessor=previous.identity(previous.WORKFLOW), complete_workflow_derivation=True,
        retained_programs=retained, compiler_profiles=7,
        planned_entry_compilations=10, planned_graph_compilations=24,
        planned_case_families=10, planned_fresh_guests=20,
        planned_cpl3_capture_entries=82, planned_cpl3_user_returns=62,
        planned_saved_new_guests=0, planned_observer_controls=28,
        default_runtime_integrated=False, full_linux_acceptance='HOLD',
        hosted_execution_claimed=False, commands=commands)


def source_paths():
    # Import the new runner first: its dynamic source inventory must see this
    # helper and every original producer subsequently loaded by the predecessor.
    runner = importlib.import_module('test_ext2_dir_whole_call_cpl3')
    result = set(previous.source_paths()) | set(runner.source_paths())
    result.update((Path(__file__).resolve(), WORKFLOW,
        ROOT/'tests/test_ext2_dir_whole_call_cpl3_controls.py',
        ROOT/'tools/ext2_dir_whole_call_cpl3.mk'))
    result.update(previous.local_import_closure((Path(__file__).resolve(),
        ROOT/'tests/test_ext2_dir_whole_call_cpl3_controls.py')))
    assert set(runner.source_paths()) <= result
    assert WORKFLOW in result and Path(__file__).resolve() in result
    return sorted(Path(path).resolve() for path in result)


def smoke(output):
    """Exercise retained failure recording and reject incomplete new workflows."""
    output = Path(output).resolve()
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    report = dict(schema='heptakernel.ext2-dir-whole-call-cpl3-ci-smoke.v1', status='FAIL',
        controls=[], new_hia_compilations=0, new_native_subject_calls=0,
        new_guest_executions=0, hosted_workflow_executions=0)
    try:
        report['contract'] = check_contract()
        # The four complete program inverses above qualify reusing these actual
        # predecessor logger/source-readback/archive controls without mutation.
        report['retained_controls'] = previous.smoke(output/'retained-program-controls')
        assert report['retained_controls']['status'] == 'PASS'
        text = WORKFLOW.read_text()
        substitutions = (
            ('missing-q35', '--boards pc q35', '--boards pc'),
            ('selected-case-only', '--boards pc q35', '--boards pc q35 --cases whole-129-records'),
            ('wrong-capture-authoring-root',
             '--root .toolchain/ext2-dir-whole-call-cpl3-kernel \\\n              --base-compiler-dir',
             '--root .toolchain/ext2-dir-whole-call-cpl3-core \\\n              --base-compiler-dir'),
            ('old-limited-source-closure', 'sources = set(ci.source_paths())',
             'sources = set(native.source_paths())'),
            ('omitted-saved-replay', '--verify-only '+PREFIX+'/native/report.json',
             '--graph-report '+PREFIX+'/graph/report.json'),
        )
        for name, old, new in substitutions:
            assert old in text, name
            mutated = text.replace(old, new, 1)
            rejected = False
            try:
                check_contract(mutated)
            except AssertionError:
                rejected = True
            assert rejected, name
            report['controls'].append(dict(name=name, rejected=True,
                synthetic_workflow_only=True, new_guest_executions=0))
        runner = importlib.import_module('test_ext2_dir_whole_call_cpl3')
        paths = set(source_paths())
        assert set(runner.source_paths()) <= paths
        assert {WORKFLOW, Path(__file__).resolve()} <= paths
        report['source_closure'] = dict(declared_paths=len(paths),
            whole_call_runner_paths=len(runner.source_paths()),
            new_runner_workflow_and_helper_included=True,
            bytes_materialized_and_verified=False)
        report['status'] = 'PASS'
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        previous.write_json(output/'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--smoke-output', type=Path)
    parser.add_argument('--inventory', type=Path)
    parser.add_argument('--extract', choices=('logger', 'qemu', 'capture', 'readback', 'archive'))
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    assert __debug__ and not sys.flags.optimize and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    if args.check:
        print(json.dumps(check_contract(), sort_keys=True), flush=True)
    if args.smoke_output:
        result = smoke(args.smoke_output)
        print(json.dumps(dict(status=result['status'], new_controls=len(result['controls']),
            retained_controls=result['retained_controls']['control_count'],
            actual_hia_compilations=0, actual_native_calls=0, actual_guest_executions=0), sort_keys=True))
    if args.inventory:
        rows = {str(path.relative_to(ROOT)): previous.identity(path) for path in source_paths()}
        assert not args.inventory.exists()
        args.inventory.parent.mkdir(parents=True, exist_ok=True)
        previous.write_json(args.inventory, dict(schema='heptakernel.ext2-dir-whole-call-cpl3-ci-sources.v1',
            sources=rows, source_count=len(rows), new_hia_compilations=0, new_guest_executions=0))
    if args.extract:
        assert args.output and not args.output.exists()
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(program(args.extract))


if __name__ == '__main__':
    main()
