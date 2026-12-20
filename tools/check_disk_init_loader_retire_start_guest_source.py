#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the runtime103 campaign to the complete unchanged runtime102 oracles."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Loader-retirement guest source checks require assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools')]
from check_disk_init_import_start_runtime_metadata_source import complete_ast

ORIGINAL = 'tests/test_disk_init_timer_activate_guest.py'
CURRENT = 'tests/test_disk_init_loader_retire_start_guest.py'
ORIGINAL_SHA256 = '2a406de91ed83c9eb34e2957e1f5769ad9e0206d4215d613afdb017c8aa552dc'
METADATA = 'tests/test_disk_init_timer_activate_runtime_metadata.py'
METADATA_SHA256 = '16b1b4f576e1692bdc1e28eaff5b22a41772224e5bcfdf1fb3c59ef2178fd020'
RETAINED_METADATA = 'tests/test_disk_init_import_start_runtime_metadata.py'
RETAINED_METADATA_SHA256 = 'ce838ec435b4497b56858355af28a3774dda41a1b33a76ddeee863399105e80e'
RETAINED = ('verify_inputs', 'main')
ALIASES = ('cases', 'observe_request', 'observe_timer', 'run_process_case', 'qualify_timer_component')
RUN_ALTERATIONS = (
    ('native_objects=102, assembly_call_sites=31, case_plan=cases()',
     'native_objects=103, assembly_call_sites=29, case_plan=cases()'),
    ("metadata_result = metadata.run(args.runtime_report, output / 'metadata')",
     "metadata_result = qualify_metadata(args.runtime_report, output / 'metadata')"),
    ('            timer_observations = [observe_timer(built, machine) for machine in machines]\n',
     '            timer_observations = [observe_timer(built, machine) for machine in machines]\n'
     '            retirement_observations = [observe_loader_retire(built, machine) for machine in machines]\n'),
    ('                request_observations=request_observations, timer_observations=timer_observations,\n',
     '                request_observations=request_observations, timer_observations=timer_observations,\n'
     '                retirement_observations=retirement_observations,\n'),
    ("write_json(directory / 'runtime102-case.json', receipt)",
     "write_json(directory / 'runtime103-case.json', receipt)"),
    ("        assert sum(len(row['timer_observations']) for row in report['results']) == 18\n",
     "        assert sum(len(row['timer_observations']) for row in report['results']) == 18\n"
     "        assert sum(len(row['retirement_observations']) for row in report['results']) == 18\n"),
    ('            timer_observations=18, complete_timer_observation_bytes_compared=18 * 16,\n',
     '            timer_observations=18, complete_timer_observation_bytes_compared=18 * 16,\n'
     '            retirement_observations=18, complete_retirement_state_bytes_compared=18 * 16,\n'
     '            complete_retirement_receipt_bytes_compared=18 * 64,\n'),
)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def function(raw, name):
    matches = [node for node in ast.parse(raw).body
        if isinstance(node, ast.FunctionDef) and node.name == name]
    assert len(matches) == 1, name
    node = matches[0]
    return node, b''.join(raw.splitlines(keepends=True)[node.lineno - 1:node.end_lineno])


def derive_run(original):
    result = original.decode()
    for before, after in RUN_ALTERATIONS:
        assert result.count(before) == 1, before
        result = result.replace(before, after, 1)
    return result.encode()


def compare(original, current, metadata):
    assert sha(original) == ORIGINAL_SHA256, 'Original runtime102 campaign changed'
    assert sha(metadata) == METADATA_SHA256, 'Original104 metadata controls changed'
    old_node, old_run = function(original, 'run')
    new_node, new_run = function(current, 'run')
    assert new_run == derive_run(old_run), 'Unlisted change to the original guest campaign'
    restored = new_run.decode()
    for before, after in reversed(RUN_ALTERATIONS):
        assert restored.count(after) == 1, after
        restored = restored.replace(after, before, 1)
    assert restored.encode() == old_run
    restored_node, _ = function(restored.encode(), 'run')
    assert complete_ast(restored_node) == complete_ast(old_node)
    retained = {}
    for name in RETAINED:
        old, old_bytes = function(original, name)
        new, new_bytes = function(current, name)
        assert old_bytes == new_bytes and complete_ast(old) == complete_ast(new), name
        retained[name] = dict(bytes=len(old_bytes), sha256=sha(old_bytes),
            complete_ast_sha256=sha(complete_ast(old).encode()))
    tree = ast.parse(current)
    for name in ALIASES:
        nodes = [node for node in tree.body if isinstance(node, ast.Assign)
            and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == name]
        assert len(nodes) == 1, name
        assert complete_ast(nodes[0].value) == complete_ast(ast.parse('prior.' + name, mode='eval').body)
        assert not any(isinstance(node, ast.FunctionDef) and node.name == name for node in tree.body)
    imports = [(alias.name, alias.asname) for item in tree.body if isinstance(item, ast.Import)
        for alias in item.names]
    for expected in (('build_disk_init_loader_retire_start_runtime', 'runtime'),
            ('test_disk_init_timer_activate_guest', 'prior'),
            ('test_disk_init_timer_activate_runtime_metadata', 'metadata')):
        assert imports.count(expected) == 1, expected
    return dict(schema='heptakernel.runtime103-retained-guest-source.v1', status='PASS_SOURCE_ONLY',
        original_file_sha256=sha(original), original_metadata_sha256=sha(metadata),
        current_file_sha256=sha(current), original_run_sha256=sha(old_run),
        current_run_sha256=sha(new_run), exact_original_run_recovered=True,
        original_run_complete_ast_recovered=True, permitted_run_substitutions=len(RUN_ALTERATIONS),
        retained_functions=retained, reused_function_aliases=list(ALIASES),
        original14_case_plan_unchanged=True, original18_snapshot_plan_unchanged=True,
        original_normal_process_timer_oracles_unchanged=True,
        original_transport_and_timer_component_gates_unchanged=True,
        original104_metadata_control_implementations_unchanged=True,
        additional_retirement_state_and_receipt_observation=True,
        runtime_verifier_reassigned=False, native_entries=0, guest_executions=0,
        runtime_qualified=False)


def check(root=ROOT):
    root = Path(root)
    assert sha((root / RETAINED_METADATA).read_bytes()) == RETAINED_METADATA_SHA256
    result = compare((root / ORIGINAL).read_bytes(), (root / CURRENT).read_bytes(),
        (root / METADATA).read_bytes())
    result['retained56_metadata_file_sha256'] = RETAINED_METADATA_SHA256
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = check()
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'report.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
