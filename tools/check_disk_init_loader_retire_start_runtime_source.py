#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recover runtime102's entire verifier and unchanged four stack invocations."""
from __future__ import annotations
import ast
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Loader-retirement source preservation requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_timer_activate_runtime_source as prior

sha, identity, function = prior.sha, prior.identity, prior.function
RETAINED = 'tools/build_disk_init_timer_activate_runtime.py'
CANDIDATE = 'tools/build_disk_init_loader_retire_start_runtime.py'
RETAINED_SHA256 = '18d3f20a2c7660e24f6ada26a61de76fd10ef1440d45cd0f9abed1aa2101875e'
VERIFIER_CHANGES = (
    ("'heptakernel.disk-init-timer-activate-runtime-build.v1'",
     "'heptakernel.disk-init-loader-retire-start-runtime-build.v1'", 1),
    ('    verify_timer_activation(report)\n',
     '    verify_timer_activation(report)\n    verify_loader_retirement(report)\n', 1),
    ("report['production_assembly_call_sites'] == len(report['native_call_binding']) == 31",
     "report['production_assembly_call_sites'] == len(report['native_call_binding']) == 29", 1),
    ("report['native_linked_object_count']==report['native']['linked_object_count']==102",
     "report['native_linked_object_count']==report['native']['linked_object_count']==103", 1),
    ("report['boot_observe_production_call_sites']==3",
     "report['boot_observe_production_call_sites']==1", 1),
)


def stack_source_paths():
    return prior.stack_source_paths() | {Path(__file__).resolve(), ROOT / RETAINED, ROOT / CANDIDATE}


def check_stack_adapters(root=ROOT):
    # No new stack adapter is installed: keep both original102 adapters and
    # the original boot/fault analyzers exactly. Their result remains the same
    # source-projection value embedded by those unchanged analyzers.
    root = Path(root)
    assert sha((root / RETAINED).read_bytes()) == RETAINED_SHA256
    return prior.check_stack_adapters(root)


def check_image_builder(root=ROOT):
    root = Path(root)
    original, proposed = (root / RETAINED).read_bytes(), (root / CANDIDATE).read_bytes()
    assert sha(original) == RETAINED_SHA256
    old_verify, new_verify = function(original, 'verify_runtime'), function(proposed, 'verify_runtime')
    assert prior.apply_changes(old_verify, VERIFIER_CHANGES) == new_verify
    recovered = prior.restore_changes(new_verify, VERIFIER_CHANGES)
    assert recovered == old_verify
    assert ast.dump(ast.parse(recovered), include_attributes=False) == ast.dump(ast.parse(old_verify), include_attributes=False)
    for name in ('input_native_build', 'verify_native_input', 'call_binding'):
        assert function(original, name) == function(proposed, name), name
    stack_calls = {}
    for name in ('build', 'verify_runtime'):
        assert prior.proof_calls(original, name) == prior.proof_calls(proposed, name)
        stack_calls[name] = prior.proof_calls(proposed, name)
    imports = [node for node in ast.parse(proposed).body if isinstance(node, ast.Import)]
    names = {alias.asname: alias.name for node in imports for alias in node.names}
    assert names['syscall_exit_stack'] == 'check_disk_init_timer_activate_syscall_exit_stack'
    assert names['callback_finish_stack'] == 'check_disk_init_timer_activate_callback_finish_stack'
    assert names['retained'] == 'build_disk_init_timer_activate_runtime'
    return dict(schema='heptakernel.loader-retire-start-image-source-projection.v1',
        status='PASS_SOURCE_ONLY', predecessor=identity(root / RETAINED), candidate=identity(root / CANDIDATE),
        complete_original_verifier_recovered=True, complete_original_verifier_AST_recovered=True,
        original_native_input_and_call_binding_helpers_unchanged=True,
        finite_verifier_changes=[dict(before=a, after=b, occurrences=n) for a, b, n in VERIFIER_CHANGES],
        original_four_stack_call_ASTs=stack_calls, original_stack_calls_per_build=4,
        original_stack_calls_per_reread=4, all_four_stack_prover_modules_unchanged=True,
        removed_inherited_verifier_checks=0, native_entries=0, guest_executions=0)
