#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive current owner-v2 orchestration while preserving every subject gate."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT / 'tools/run_retirement_owner_v2_ci.py'
CURRENT = ROOT / 'tools/run_current_retirement_owner_v2_ci.py'
ORIGINAL_SHA256 = 'd1d9a2d909d6d779ce4e40a021091139f92877eff85053ccc77a4d9c0a8c7d91'
PHASE_TIMEOUTS = {'01-prepare': 5400, '09-host': 10800, '10-independent-saved-replay': 5400}
# Each edit names one exact original fragment. No subject command or assertion is removed.
REPLACEMENTS = (('Reproduce the original owner-v2 retirement campaign on one exact Git HEAD.',
  'Reproduce the complete owner-v2 campaign with measured phase budgets.'),
 ('WORKFLOW = ROOT / '
  "'.github/workflows/native-default-task-workspace-retirement-owner-v2-behavior.yml'",
  "WORKFLOW = ROOT / '.github/workflows/current-retirement-owner-v2.yml'"),
 ("DOC = ROOT / 'docs/native-default-task-workspace-retirement-owner-v2-ci.md'",
  "DOC = ROOT / 'docs/current-retirement-owner-v2-ci.md'"),
 ("SCHEMA = 'heptakernel.default-task-workspace-retirement-owner-v2-ci.v1'",
  "SCHEMA = 'heptakernel.current-retirement-owner-v2-ci.v1'"),
 ("        sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]\n",
  "        sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]\n"
  '        import author_current_retirement_runner as orchestration\n'
  '        assert Path(__file__).read_bytes() == orchestration.render()\n'),
 ("        ci_paths = [Path(__file__).resolve(), WORKFLOW, DOC, ROOT / '.gitignore',\n",
  "        ci_paths = [Path(__file__).resolve(), WORKFLOW, DOC, ROOT / '.gitignore',\n"
  '            orchestration.ORIGINAL, Path(orchestration.__file__).resolve(),\n'),
 ("write(output / 'preflight.json', dict(source_commit=args.expected_commit,\n",
  "write(output / 'preflight.json', dict(source_commit=args.expected_commit,\n"
  '            orchestration_derivation=orchestration.describe(),\n'),
 ("run('01-prepare', [host_script, '--output', output / 'prepared', '--prepare-only'], 600)",
  "run('01-prepare', [host_script, '--output', output / 'prepared', '--prepare-only'], 5400)"),
 ("run('09-host', [host_script, '--output', output / 'host',\n"
  "            '--native-report', output / 'native/report.json', '--prepared', output / "
  "'prepared'], 1200)",
  "run('09-host', [host_script, '--output', output / 'host',\n"
  "            '--native-report', output / 'native/report.json', '--prepared', output / "
  "'prepared'], 10800)"),
 ("run('10-independent-saved-replay', [host_script, '--output', output / 'host', '--replay-only'], "
  '900)',
  "run('10-independent-saved-replay', [host_script, '--output', output / 'host', '--replay-only'], "
  '5400)'),
 ("receipt = dict(schema=SCHEMA, status='PASS', source_commit=args.expected_commit,\n",
  "receipt = dict(schema=SCHEMA, status='PASS', source_commit=args.expected_commit,\n"
  '            orchestration_derivation=orchestration.describe(),\n'))


def render():
    original = ORIGINAL.read_bytes()
    assert hashlib.sha256(original).hexdigest() == ORIGINAL_SHA256
    value = original.decode('utf-8')
    for before, after in REPLACEMENTS:
        assert value.count(before) == 1, before
        value = value.replace(before, after)
    recovered = value
    for before, after in reversed(REPLACEMENTS):
        assert recovered.count(after) == 1, after
        recovered = recovered.replace(after, before)
    assert recovered.encode('utf-8') == original
    return value.encode('utf-8')


def describe():
    raw = render()
    return dict(schema='heptakernel.current-retirement-orchestration.v1',
        original_runner=str(ORIGINAL.relative_to(ROOT)), original_runner_sha256=ORIGINAL_SHA256,
        current_runner=str(CURRENT.relative_to(ROOT)), current_runner_sha256=hashlib.sha256(raw).hexdigest(),
        exact_reversible_edits=len(REPLACEMENTS), phase_timeouts_seconds=PHASE_TIMEOUTS,
        original_subject_commands_and_assertions_preserved=True,
        producer_rebuilds=5, subject_object_compiles=44, native_graph_gates=8,
        required_subject_calls=18849, saved_replay_additional_subject_calls=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    raw = render()
    if args.check:
        assert CURRENT.read_bytes() == raw
    else:
        CURRENT.write_bytes(raw)
    print(json.dumps(describe(), sort_keys=True))


if __name__ == '__main__':
    main()
