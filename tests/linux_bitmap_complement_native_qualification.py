#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify a fixed complement report with complete prelink and linker bindings."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import re
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import test_linux_bitmap_complement_v1_native as campaign

native, catalog = campaign.native, campaign.catalog
require, same = campaign.require, campaign.exact


def admission_and_link(build, directory):
    for key, expected in (('subject_compiler_invocations', 2), ('gate_compiler_invocations', 1),
                          ('subject_library_loads', 0), ('subject_calls', 0), ('guest_executions', 0)):
        require(type(build[key]) is int and build[key] == expected, 'Build count differs: ' + key)
    lock = native.prelink.load_lock()
    receipt = dict(source_sha256=lock['source_sha256'], object_sha256=lock['object_sha256'],
                   loaded_complete_text_sha256=lock['text_sha256'], loaded_complete_text_unchanged=True,
                   compiler_sha256=lock['compiler_sha256'], undefined_symbols=[], profile=lock['profile'],
                   lock_sha256=native.sha(native.prelink.LOCK_PATH.read_bytes()), object_capacity=24,
                   abi_record_capacity=1024, output_bytes=256, workspace_bytes=65536,
                   original_16_object_gate_and_locks_unchanged=True)
    same(build['prelink'], dict(code=0, receipt=receipt, seals=15), 'Prelink receipt differs')
    admission = directory / 'admission'
    require((admission / 'gate.hepta').read_bytes() == native.prelink.SOURCE.read_bytes(),
            'Prelink source differs')
    gate_object = (admission / 'gate.o').read_bytes()
    require(native.sha(gate_object) == lock['object_sha256']
            and (admission / 'gate.stdout').read_bytes() == gate_object
            and (admission / 'gate.stderr').read_bytes() == b'', 'Prelink compiler output differs')
    original_text = native.elf(gate_object)['sections']['.text']['data']
    linked = native.elf((admission / 'gate.so').read_bytes())
    require(linked['sections']['.text']['data'] == original_text
            and native.sha(original_text) == lock['text_sha256'], 'Prelink linked text differs')
    require(not any(row['name'] and row['section'] == 0 for row in linked['records']),
            'Prelink library has undefined imports')
    link = catalog.read_json((directory / 'link.json').read_bytes())
    require(type(link) is dict and set(link) == {'argv', 'exit_code', 'tool'}, 'Link receipt fields differ')
    require(type(link['exit_code']) is int and link['exit_code'] == 0, 'Link process failed or differs')
    argv = link['argv']
    require(type(argv) is list and len(argv) == 11, 'Link argument count differs')
    same(argv[1:10], ['-shared', '--no-undefined', '-Bsymbolic', '--hash-style=gnu',
                     '--build-id=none', '-z', 'noexecstack', '-o', str(directory / 'subject.so')],
         'Link arguments differ')
    require(type(argv[10]) is str and re.fullmatch(r'/proc/self/fd/[0-9]+', argv[10]) is not None,
            'Link input is not a sealed file-descriptor path')
    same(native.identity(argv[0]), link['tool'], 'Link tool identity differs')
    require((directory / 'link.stdout').read_bytes() == b''
            and (directory / 'link.stderr').read_bytes() == b'', 'Link process diagnostics')
    return dict(prelink_source_sha256=lock['source_sha256'], prelink_object_sha256=lock['object_sha256'],
                prelink_text_sha256=lock['text_sha256'], seals=15,
                subject_compiler_invocations=2, gate_compiler_invocations=1,
                linker=link['tool'], required_artifacts=len(campaign.BUILD_ARTIFACT_NAMES))


def refuses(label, callback):
    try:
        callback()
    except (AssertionError, ValueError, KeyError, TypeError, OSError):
        return label
    raise AssertionError('Changed qualification evidence accepted: ' + label)


def build_refusals(name, build, directory, source):
    labels = []
    changed = copy.deepcopy(build)
    omitted = {'admission/gate.hepta', 'admission/gate.o', 'admission/gate.so',
               'admission/gate.stdout', 'admission/gate.stderr',
               'link.json', 'link.stdout', 'link.stderr'}
    for key in omitted:
        del changed['artifacts'][key]
    changed['prelink'] = {}
    unavailable = {directory / key for key in omitted | {'report.json'}}
    original_read = Path.read_bytes
    def hidden(path):
        if path in unavailable:
            raise FileNotFoundError(str(path))
        return original_read(path)
    with patch.object(Path, 'read_bytes', hidden):
        labels.append(refuses(name + '/nine-files-and-artifact-entries-removed',
                              lambda: campaign.verify_primitive_build(changed, directory, source)))
    changed = copy.deepcopy(build)
    changed['prelink'] = {}
    labels.append(refuses(name + '/empty-prelink', lambda: admission_and_link(changed, directory)))
    link_path = directory / 'link.json'
    link = catalog.read_json(link_path.read_bytes())
    link['exit_code'] = 1
    payload = catalog.canonical(link).encode()
    def changed_link(path):
        return payload if path == link_path else original_read(path)
    with patch.object(Path, 'read_bytes', changed_link):
        labels.append(refuses(name + '/nonzero-link-result', lambda: admission_and_link(build, directory)))
    return labels


def qualify(output, expected_sha256):
    require(sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode is True,
            'Qualification requires -I -S -B')
    require(re.fullmatch('[0-9a-f]{64}', expected_sha256) is not None, 'Expected report SHA-256 is required')
    output = output.resolve()
    report_file = output / 'report.json'
    raw = report_file.read_bytes()
    require(native.sha(raw) == expected_sha256, 'Original execution report identity differs')
    report = catalog.read_json(raw)
    replay = campaign.replay(report)
    rows = [('correct', report['build'], output / 'build', campaign.SOURCE)]
    for name in campaign.CONTROL_NAMES:
        directory = output / 'controls' / name
        rows.append((name, catalog.read_json((directory / 'report.json').read_bytes()),
                     directory, output / 'controls' / (name + '.hepta')))
    builds, refusals = {}, []
    for name, build, directory, source in rows:
        campaign.verify_primitive_build(build, directory, source)
        builds[name] = admission_and_link(build, directory)
        refusals.extend(build_refusals(name, build, directory, source))
    require(len(refusals) == 12, 'Incomplete admission/link refusal catalog')
    require(report_file.read_bytes() == raw, 'Original execution report changed')
    campaign.verify_identity_map(report['artifacts'], output, campaign.artifact_names(), 'Original campaign artifacts')
    return dict(schema='heptakernel.linux-bitmap-complement-native-qualification.v1', status='PASS',
                execution_report=native.identity(report_file), qualifier=native.identity(__file__),
                replay=replay, builds=builds, refusals=refusals, refused_changes=len(refusals),
                original_execution_files_unchanged=True, new_subject_calls=0,
                new_subject_compiles=0, new_subject_library_loads=0, new_native_gate_calls=0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--expected-report-sha256', required=True)
    args = parser.parse_args()
    print(json.dumps(qualify(args.output, args.expected_report_sha256), sort_keys=True))
