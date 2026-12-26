#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise role substitutions against a real, retained QEMU runtime report."""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reader', required=True, type=Path)
    parser.add_argument('--report', required=True, type=Path)
    parser.add_argument('--expected-root', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    assert not args.output.exists(), 'Control output already exists'
    args.output.mkdir(parents=True)
    specification = importlib.util.spec_from_file_location('role_reader', args.reader)
    reader = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(reader)
    original = reader.strict_json(args.report.read_bytes())
    source_identity = reader.identity(args.report)
    root = args.expected_root.resolve()
    original_roles = reader.bind_roles(original, root)
    baseline = reader.verify(args.report, root)
    (args.output / 'baseline-readback.json').write_text(json.dumps(baseline, sort_keys=True, indent=2) + '\n')
    controls = []

    def execute(name, report=None, raw=None, expected=''):
        destination = args.output / (name + '.json')
        if raw is None:
            raw = (json.dumps(report, sort_keys=True, indent=2) + '\n').encode()
        destination.write_bytes(raw)
        try:
            reader.verify(destination, root)
        except (ValueError, KeyError, TypeError, IndexError) as error:
            assert expected in str(error), (name, type(error).__name__, str(error), expected)
            controls.append(dict(name=name, report=reader.identity(destination),
                                 rejected=True, error_type=type(error).__name__, error=str(error)))
        else:
            raise AssertionError('Corrupted report accepted: ' + name)

    substitutions = [
        ('binary-as-wrapper', 'binary', original['wrapper']),
        ('wrapper-as-source', 'wrapper', original['source']),
        ('release-as-index', 'release', original['index']),
        ('index-as-release', 'index', original['release']),
        ('plan-as-release', 'package_plan', original['release']),
        ('stdout-as-stderr', 'signature_stdout', original['signature_stderr']),
        ('stderr-as-stdout', 'signature_stderr', original['signature_stdout']),
        ('shell-as-gpg', 'shell', original['gpg']),
        ('python-as-gpg', 'python', original['gpg']),
        ('keyring-as-release', 'keyring', original['release']),
        ('gpg-as-python', 'gpg', original['python']),
    ]
    for name, field, replacement in substitutions:
        report = copy.deepcopy(original)
        report[field] = copy.deepcopy(replacement)
        execute(name, report, expected='canonical role: ' + field)

    mutations = [
        ('changed-root', lambda d: d.update(root=str(root.parent)), 'caller-selected runtime'),
        ('noncanonical-runtime', lambda d: d.update(runtime=str(root / 'runtime/../runtime')), 'caller-selected runtime'),
        ('different-qualifier', lambda d: d.update(source=original['wrapper']), 'qualifier source changed'),
        ('changed-version', lambda d: d.update(version='QEMU emulator version 0.0.0\n'), 'version or signed archive source'),
        ('changed-release-source', lambda d: d.update(source_url=original['source_url']+'?different=1'), 'version or signed archive source'),
        ('binary-no-executable-inventory', lambda d: d['runtime_files']['usr/bin/qemu-system-x86_64'].update(mode=0o644), 'qualified executable inventory'),
        ('binary-missing-inventory', lambda d: d['runtime_files'].pop('usr/bin/qemu-system-x86_64'), 'qualified executable inventory'),
        ('boolean-identity-size', lambda d: d['binary'].update(bytes=True), 'Invalid artifact identity for role: binary'),
    ]
    for name, mutate, expected in mutations:
        report = copy.deepcopy(original)
        mutate(report)
        execute(name, report, expected=expected)
    report = copy.deepcopy(original)
    first = sorted(report['packages'])[0]
    report['packages'][first]['file'] = copy.deepcopy(original['index'])
    execute('package-as-index', report, expected='canonical role: package:' + first)
    report = copy.deepcopy(original)
    report['packages'][first]['metadata']['Filename'] = '../escape.deb'
    execute('package-escaping-role', report, expected='escapes its download role')
    raw = args.report.read_bytes()
    execute('duplicate-binary-field', raw=b'{"binary": {},' + raw.lstrip()[1:], expected='Duplicate JSON field: binary')
    execute('non-finite-value', raw=raw.rstrip()[:-1] + b',"extra": NaN}\n', expected='Non-finite JSON value')

    # Identical bytes with a refreshed identity still have the wrong role path.
    clone = args.output / 'wrapper-copy'
    clone.write_bytes(Path(original['wrapper']['path']).read_bytes())
    report = copy.deepcopy(original)
    report['wrapper'] = reader.identity(clone)
    execute('rehash-identical-wrapper-copy', report, expected='canonical role: wrapper')

    # Preserve the specific prior omission as an actual retained-verifier run.
    old = dict(__name__='retained_role_control', __file__=original['source']['path'])
    source = Path(original['source']['path']).read_bytes()
    assert reader.identity(original['source']['path']) == original_roles['source']
    exec(compile(source, original['source']['path'], 'exec'), old)
    old_input = copy.deepcopy(original)
    old_input['binary'] = copy.deepcopy(original['wrapper'])
    old_accepted = old['verify'](old_input) == old_input
    assert old_accepted, 'The retained verifier behavior changed'

    assert reader.identity(args.report) == source_identity
    assert reader.bind_roles(original, root) == original_roles
    result = dict(schema='heptakernel.owner-qemu-role-controls.v1', status='PASS',
                  source=reader.identity(__file__), reader=reader.identity(args.reader),
                  original_report=source_identity, expected_root=str(root),
                  baseline_readback=reader.identity(args.output / 'baseline-readback.json'),
                  controls=controls, rejected_controls=len(controls),
                  original_binary_role_substitution_accepted=old_accepted,
                  strengthened_binary_role_substitution_rejected=True,
                  original_report_and_roles_unchanged=True, retained_full_verifier_runs=2,
                  new_guest_executions=0)
    (args.output / 'report.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: result[key] for key in ('status', 'rejected_controls',
          'retained_full_verifier_runs', 'new_guest_executions')}, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
