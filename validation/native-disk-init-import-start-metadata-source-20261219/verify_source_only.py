#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce the source projection check without importing a runtime subject."""
from __future__ import annotations
import argparse
import ast
import importlib.util
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Source proof requires assertions')
ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / 'tools/check_disk_init_import_start_runtime_metadata_source.py'
NEGATIVE_CONTROLS = (
    ('renamed-original-case', b"('event-type',32+48)", b"('event-type-renamed',32+48)"),
    ('lowered-control-count', b'assert len(controls)-before==50', b'assert len(controls)-before==49'),
    ('old-default-resolver', b'current_owner._resolved_bootcall_inputs(current,changed)',
     b'owner._resolved_bootcall_inputs(layer,changed)'),
    ('wrong-observer-index', b'changed[key].pop(99)', b'changed[key].pop(100)'),
    ('discard-current-tail-inputs', b'before=len(controls);inputs=current_owner.bootcall_inputs(current)',
     b'before=len(controls);inputs=owner.bootcall_inputs(layer)'),
    ('helper-replacement', b'reject = prior.reject', b'reject = prior.patch_file'),
)


def run():
    spec = importlib.util.spec_from_file_location('metadata_source_guard', CHECKER)
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    report = guard.check(ROOT)
    old, new = (ROOT / guard.ORIGINAL).read_bytes(), (ROOT / guard.CURRENT).read_bytes()
    for name in (guard.ORIGINAL, guard.CURRENT, 'tools/check_disk_init_import_start_runtime_metadata_source.py'):
        ast.parse((ROOT / name).read_bytes())
    negatives = []
    for name, before, after in NEGATIVE_CONTROLS:
        assert new.count(before) == 1, name
        try:
            guard.compare(old, new.replace(before, after))
        except AssertionError:
            negatives.append(dict(name=name, status='REJECT', native_entries=0, guest_executions=0))
        else:
            raise AssertionError(('source mutation accepted', name))
    assert len(negatives) == 6
    report.update(source_guard_negative_controls=negatives, source_guard_rejected_controls=6,
        runtime_metadata_controls_executed=0, current_full_runtime_builder_available_in_baseline=False,
        baseline_branch_execution_scope='source-only; complete runtime101 image profile is an integration dependency')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = run()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as stream:
        stream.write(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=report['status'], original_controls=50, expected_runtime_controls=56,
        source_guard_rejected_controls=6, runtime_metadata_controls_executed=0, native_entries=0, guest_executions=0)))


if __name__ == '__main__':
    main()
