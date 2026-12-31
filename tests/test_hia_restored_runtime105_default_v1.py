#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic metadata and real temporary-file controls, never guest qualification."""
from __future__ import annotations
import argparse
import copy
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from unittest import mock

if sys.flags.optimize or not __debug__:
    raise SystemExit('Default preparation controls require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import prepare_hia_restored_runtime105_default_v1 as subject


def fixture():
    names = {
        'runtime': ('pc-a', 'pc-b', 'pc-missing-second', 'pc-bad-elf', 'pc-bad-layout',
                    'q35-a', 'q35-b', 'q35-missing-second', 'q35-bad-elf', 'q35-bad-layout',
                    'pc-low-ram', 'q35-module-overlap'),
        'anon': ('pc-a', 'pc-b', 'q35-a', 'q35-b'),
        'mprotect': ('pc-a', 'pc-b', 'q35-a', 'q35-b'),
        'usercopy': ('pc-a', 'pc-b', 'q35-a', 'q35-b'),
    }
    expected = {(suite, name): dict(name=name, fixture_only=True)
                for suite, cases in names.items() for name in cases}
    def identity(name):
        return dict(path='/synthetic/' + name, bytes=1, sha256='0' * 64)
    selection, images = identity('build'), dict(linked=identity('linked'), image=identity('image'))
    execution_identity = identity('execution')
    fields = dict(restored_clock_admission=identity('clock'), restoration_receipt=identity('restore'),
                  execution_clock_domain=dict(fixture_only=True), original_image_frozen_monotonic_ns=1)
    counts = dict(boots=24, complete_24_case_matrix=True, successful_configuration_observations=16,
                  early_zero_header_refusals=8, successful_user_entry_observations=16,
                  early_user_entry_refusals=8, internal_user_entry_calls_directly_traced=False,
                  unexpected_return_guest_path_qualified=False,
                  suites={suite: dict(boots=len(cases)) for suite, cases in names.items()})
    execution = dict(schema=subject.EXECUTION_SCHEMA, status='PASS', build_report=selection,
                     runtime_image=images['image'], native_linked_object_count=105,
                     runtime_qualified=True, complete_production_matrix_qualified=True,
                     all_captured_cases_semantically_replayed=True, original_functions_unchanged=True,
                     new_provider_preflight_and_final_readback=True, original_main_functions_executed=False,
                     original_validator_functions_replaced=False, original_module_globals_modified=False,
                     default_runtime_installed=False, full_linux_acceptance='HOLD', counts=counts,
                     results=[dict(suite=suite, case=case) for (suite, _), case in expected.items()],
                     new_guest_executions=24, development_filtered=False, selected_suites=list(names),
                     tools=dict(fixture_only=True), **fields)
    aggregate = copy.deepcopy(execution)
    aggregate.update(schema=subject.EXECUTION_SCHEMA + '.aggregate', new_guest_executions=0,
                     qualified_observed_guest_boots=24, execution_reports=[execution_identity])
    return dict(execution=execution, aggregate=aggregate, selection=selection, images=images,
                execution_identity=execution_identity, receipt_fields=fields, expected_cases=expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    assert not output.exists() and output.parent.is_dir()
    outcomes = []
    def accept(name, action):
        action()
        outcomes.append(dict(name=name, outcome='ACCEPTED'))
    def reject(name, action, errors=(ValueError, KeyError, AssertionError)):
        try:
            action()
        except errors as error:
            outcomes.append(dict(name=name, outcome='REJECTED', exception=type(error).__name__))
        else:
            raise AssertionError('Control unexpectedly accepted: ' + name)
    def metadata(name, change):
        data = fixture()
        change(data)
        reject(name, lambda: subject.validate_guest_metadata(**data))
    accept('exact-synthetic-metadata', lambda: subject.validate_guest_metadata(**fixture()))
    for report_name in ('execution', 'aggregate'):
        for key in ('schema', 'status', 'build_report', 'runtime_image', 'native_linked_object_count',
                    'runtime_qualified', 'complete_production_matrix_qualified',
                    'all_captured_cases_semantically_replayed', 'original_functions_unchanged',
                    'new_provider_preflight_and_final_readback', 'original_main_functions_executed',
                    'original_validator_functions_replaced', 'original_module_globals_modified',
                    'default_runtime_installed', 'full_linux_acceptance'):
            metadata(report_name + '-missing-' + key,
                     lambda d, report_name=report_name, key=key: d[report_name].pop(key))
        for key in ('runtime_qualified', 'complete_production_matrix_qualified',
                    'all_captured_cases_semantically_replayed', 'original_functions_unchanged',
                    'new_provider_preflight_and_final_readback'):
            metadata(report_name + '-false-' + key,
                     lambda d, report_name=report_name, key=key: d[report_name].__setitem__(key, False))
        for key in ('original_main_functions_executed', 'original_validator_functions_replaced',
                    'original_module_globals_modified', 'default_runtime_installed'):
            metadata(report_name + '-true-' + key,
                     lambda d, report_name=report_name, key=key: d[report_name].__setitem__(key, True))
        for key in ('successful_configuration_observations', 'early_zero_header_refusals',
                    'successful_user_entry_observations', 'early_user_entry_refusals', 'boots'):
            metadata(report_name + '-wrong-count-' + key,
                     lambda d, report_name=report_name, key=key: d[report_name]['counts'].__setitem__(key, 0))
        for key in fixture()['receipt_fields']:
            metadata(report_name + '-missing-binding-' + key,
                     lambda d, report_name=report_name, key=key: d[report_name].pop(key))
            metadata(report_name + '-wrong-binding-' + key,
                     lambda d, report_name=report_name, key=key: d[report_name].__setitem__(key, None))
        metadata(report_name + '-swapped-schema', lambda d, report_name=report_name:
                 d[report_name].__setitem__('schema', subject.EXECUTION_SCHEMA
                                          + ('.aggregate' if report_name == 'execution' else '')))
        metadata(report_name + '-wrong-suite-partition', lambda d, report_name=report_name:
                 d[report_name]['counts']['suites']['runtime'].__setitem__('boots', 11))
        metadata(report_name + '-unexpected-internal-call-credit', lambda d, report_name=report_name:
                 d[report_name]['counts'].__setitem__('internal_user_entry_calls_directly_traced', True))
        metadata(report_name + '-unexpected-return-path-credit', lambda d, report_name=report_name:
                 d[report_name]['counts'].__setitem__('unexpected_return_guest_path_qualified', True))
        metadata(report_name + '-duplicate-case', lambda d, report_name=report_name:
                 d[report_name]['results'].__setitem__(1, copy.deepcopy(d[report_name]['results'][0])))
        metadata(report_name + '-wrong-case-parameters', lambda d, report_name=report_name:
                 d[report_name]['results'][0].__setitem__('case', dict(name='pc-a', fixture_only=False)))
    metadata('missing-clock-binding-contract', lambda d: d.__setitem__('receipt_fields', {}))
    metadata('missing-linked-elf', lambda d: d['images'].pop('linked'))
    metadata('incomplete-expected-schedule', lambda d: d['expected_cases'].pop(('runtime', 'pc-a')))
    metadata('development-filtered', lambda d: d['execution'].__setitem__('development_filtered', True))
    metadata('changed-selected-suites', lambda d: d['execution']['selected_suites'].reverse())
    metadata('boolean-guest-count', lambda d: d['execution'].__setitem__('new_guest_executions', True))
    metadata('aggregate-claims-new-guests', lambda d: d['aggregate'].__setitem__('new_guest_executions', 24))
    metadata('aggregate-boolean-zero', lambda d: d['aggregate'].__setitem__('new_guest_executions', False))
    metadata('aggregate-wrong-observed-count', lambda d: d['aggregate'].__setitem__('qualified_observed_guest_boots', 23))
    metadata('aggregate-other-execution', lambda d: d['aggregate'].__setitem__('execution_reports', []))
    metadata('aggregate-tool-drift', lambda d: d['aggregate'].__setitem__('tools', dict(changed=True)))

    with tempfile.TemporaryDirectory(prefix='restored-default-controls-') as temporary:
        root = Path(temporary).resolve()
        protected = root / 'inputs'
        protected.mkdir()
        accept('separate-review-output', lambda: subject.separate_output(root / 'review', (protected,)))
        reject('output-inside-input-tree', lambda: subject.separate_output(protected / 'review', (protected,)))
        reject('existing-output', lambda: subject.separate_output(protected, (protected,)))
        reject('missing-output-parent', lambda: subject.separate_output(root / 'missing/review', (protected,)))
        alias = root / 'alias'
        alias.symlink_to(protected, target_is_directory=True)
        reject('aliased-output-parent', lambda: subject.separate_output(alias / 'review', (protected,)))
        makefile = root / 'Makefile'
        before = (b'.DEFAULT_GOAL := all\ninclude tools/hia_production_boot_v1.mk\n'
                  b'include tools/hia_production_boot_v2.mk\nall: production-kernel-v2\n')
        makefile.write_bytes(before)
        makefile.chmod(0o640)
        after, transform = subject.reviewed_makefile(before)
        assert transform['root_make_changes'] == 2
        reject('ancestor-conditional-all-route', lambda: subject.reviewed_makefile(before.replace(
            b'all: production-kernel-v2\n', b'ifeq (x,x)\nall: production-kernel-v2\nendif\n')))
        reject('ancestor-all-recipe', lambda: subject.reviewed_makefile(before + b'\t@echo changed\n'))
        old_inode = makefile.stat().st_ino
        def actual_replace():
            assert subject.replace_makefile(makefile, before, after, 0o640) is True
            assert makefile.read_bytes() == after and stat.S_IMODE(makefile.stat().st_mode) == 0o640
            assert makefile.stat().st_ino != old_inode
        accept('actual-atomic-Makefile-replacement', actual_replace)
        replacement_inode = makefile.stat().st_ino
        def actual_noop():
            assert subject.replace_makefile(makefile, after, after, 0o640) is False
            assert makefile.stat().st_ino == replacement_inode and makefile.read_bytes() == after
        accept('actual-already-selected-Makefile-noop', actual_noop)
        drift = after + b'# independent drift\n'
        makefile.write_bytes(drift)
        reject('actual-Makefile-drift', lambda: subject.replace_makefile(makefile, after, before, 0o640))
        assert makefile.read_bytes() == drift
        symlink = root / 'Makefile.alias'
        symlink.symlink_to(makefile)
        reject('actual-Makefile-symlink', lambda: subject.replace_makefile(symlink, drift, before, 0o640))
        assert makefile.read_bytes() == drift
        def mutation_receipt():
            return dict(make_replacement_attempted=False, local_makefile_changed=False,
                        make_replacement_readback_completed=False)
        makefile.write_bytes(before)
        receipt = mutation_receipt()
        real_read = Path.read_bytes
        reads = 0
        def fail_final_read(path):
            nonlocal reads
            if path == makefile:
                reads += 1
                if reads == 3:
                    raise OSError('Injected post-replace readback failure')
            return real_read(path)
        with mock.patch.object(Path, 'read_bytes', fail_final_read):
            reject('actual-replace-with-injected-final-read-failure',
                   lambda: subject.replace_makefile(makefile, before, after, 0o640, receipt), errors=(OSError,))
        assert reads == 3 and makefile.read_bytes() == after
        assert receipt == dict(make_replacement_attempted=True, local_makefile_changed=True,
                               make_replacement_readback_completed=False)
        makefile.write_bytes(before)
        receipt = mutation_receipt()
        with mock.patch.object(subject.os, 'replace', side_effect=OSError('Injected replace failure')):
            reject('injected-replace-error-keeps-outcome-unknown',
                   lambda: subject.replace_makefile(makefile, before, after, 0o640, receipt), errors=(OSError,))
        assert makefile.read_bytes() == before
        assert receipt == dict(make_replacement_attempted=True, local_makefile_changed=None,
                               make_replacement_readback_completed=False)
        assert not list(root.glob('.Makefile-restored105-*'))

    result = dict(schema='heptakernel.restored-runtime105-default-controls.v1', status='PASS',
                  scope='Synthetic result metadata and actual temporary-file mutation boundaries only',
                  accepted_controls=sum(row['outcome'] == 'ACCEPTED' for row in outcomes),
                  rejected_controls=sum(row['outcome'] == 'REJECTED' for row in outcomes), controls=outcomes,
                  full_original_provider_executed=False, actual_adopted_entry_verified=False,
                  actual_restoration_verified=False, actual_guest_evidence_verified=False,
                  default_runtime_installed=False, original_reports_rewritten=False,
                  new_guest_executions=0, new_clock_admissions=0, new_hia_compiler_invocations=0,
                  full_linux_acceptance='HOLD', sources={name: subject.identity(path) for name, path in
                  (('test', __file__), ('preparer', subject.__file__),
                   ('original_preparer', subject.original_default.__file__))})
    subject.original_default.save(output, result)
    print(json.dumps({key: value for key, value in result.items() if key not in ('controls', 'sources')}, sort_keys=True))


if __name__ == '__main__':
    main()
