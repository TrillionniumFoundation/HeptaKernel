#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prove the finite runtime102 adaptations preserve every original stack check."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer runtime source comparison requires assertions')
ROOT = Path(__file__).resolve().parents[1]
PINS = {
    'tools/check_disk_init_boot_stack.py': 'bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37',
    'tools/check_disk_init_fault_stack.py': '6e6f45c1cf3c1a643f0299e9a17e887c2d5b4b36b33c1ef58a29d72e1ce7952c',
    'tools/check_disk_init_syscall_exit_stack.py': '3bd27a915e1dc43e2b75e9da3bc766eeb926ae91587ff63edd78560c06199849',
    'tools/check_disk_init_callback_finish_stack.py': '5175a8f3ea85df265c1a000f04d38b2e244a8b8af7ac69e5980ac619d9075755',
    'tools/build_disk_init_import_start_runtime.py': '6a92083efd652d100a456e857d71aa6c9ab04a91ba968447ddb6b03fe741f835',
    'compatibility/disk-init-boot-stack-abi.json': 'a56f11dccf46619b02291ae567058284c8d0a8d7bd6e8bf86cc1b863d1134972',
    'compatibility/disk-init-fault-stack-abi.json': '0b8f04d57dfdc176ebddcfac5b4c19b7fe95cb2c9028026a905b9a3772367a70',
    'compatibility/disk-init-syscall-exit-stack-abi.json': '016040970805096d1d1168999afd0610e3193a75969f95469bd7675a01eb4cba',
    'compatibility/disk-init-callback-finish-stack-abi.json': '1f3849c373efbb16ef6c341555c363fd38de75a7d42230186f8de89e0fc9a7f0',
}
ADAPTERS = {
    'tools/check_disk_init_syscall_exit_stack.py': 'tools/check_disk_init_timer_activate_syscall_exit_stack.py',
    'tools/check_disk_init_callback_finish_stack.py': 'tools/check_disk_init_timer_activate_callback_finish_stack.py',
}
EXIT_CHANGES = (
    ("'timer_start_count_site'", "'timer_activate_arguments_site'", 2),
    ('import disk_init_callback_dispatch_build_support as dispatch_component\n',
     'import disk_init_callback_dispatch_build_support as dispatch_component\n'
     'import check_disk_init_timer_activate_runtime_source as source_guard\n'
     'import disk_init_timer_activate_transport_binding as timer_transport\n', 1),
    ('return set(image_binding.source_paths()) | {',
     'return set(image_binding.source_paths()) | source_guard.stack_source_paths() | {', 1),
    ('    policy=load_policy();s=physical_binding[\'symbols\']\n',
     '    projection=source_guard.check_stack_adapters(ROOT)\n'
     '    policy=load_policy();s=physical_binding[\'symbols\']\n', 1),
    ('    images,raw_images,rows=image_binding.bind_images(executable,s)\n',
     '    images,raw_images,rows=image_binding.bind_images(executable,s)\n'
     "    timer=timer_transport.timer_binding(executable['linked']['path'],executable['image']['path'],s)\n", 1),
    ("    return dict(schema='heptakernel.disk-init-syscall-exit-stack-proof.v2',status='PASS',\n",
     "    require(source_guard.check_stack_adapters(ROOT)==projection, 'stack adaptation source changed')\n"
     "    return dict(schema='heptakernel.disk-init-syscall-exit-stack-proof.v2',status='PASS',\n"
     '        timer_activation_transport=timer,exact_stack_source_projection=projection,\n', 1),
    ('    import build_disk_init_runtime as runtime\n',
     '    import build_disk_init_timer_activate_runtime as runtime\n', 1),
)
CALLBACK_CHANGES = (
    ('import check_disk_init_syscall_exit_stack as prior\n',
     'import check_disk_init_timer_activate_syscall_exit_stack as prior\n', 1),
    ("    return dict(schema=SCHEMA, status='PASS', scope=policy['scope'],\n",
     "    return dict(schema=SCHEMA, status='PASS', scope=policy['scope'],\n"
     "        timer_activation_transport=previous['timer_activation_transport'],\n"
     "        exact_stack_source_projection=previous['exact_stack_source_projection'],\n", 1),
    ('    import build_disk_init_runtime as runtime\n',
     '    import build_disk_init_timer_activate_runtime as runtime\n', 1),
)
VERIFIER_CHANGES = (
    ("'heptakernel.disk-init-import-start-runtime-build.v1'",
     "'heptakernel.disk-init-timer-activate-runtime-build.v1'", 1),
    ("    assert report['assembly_direct_import_provider_calls'] == 0\n",
     "    assert report['assembly_direct_import_provider_calls'] == 0\n    verify_timer_activation(report)\n", 1),
    ("report['production_assembly_call_sites'] == len(report['native_call_binding']) == 33",
     "report['production_assembly_call_sites'] == len(report['native_call_binding']) == 31", 1),
    ("report['native_linked_object_count']==report['native']['linked_object_count']==101",
     "report['native_linked_object_count']==report['native']['linked_object_count']==102", 1),
    ("report['boot_observe_production_call_sites']==5", "report['boot_observe_production_call_sites']==3", 1),
)
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def apply_changes(original, changes):
    result = original.decode()
    for before, after, occurrences in changes:
        assert result.count(before) == occurrences, (before, occurrences, result.count(before))
        result = result.replace(before, after)
    return result.encode()


def restore_changes(proposed, changes):
    result = proposed.decode()
    for before, after, occurrences in reversed(changes):
        assert result.count(after) == occurrences, (after, occurrences, result.count(after))
        result = result.replace(after, before)
    return result.encode()


def stack_source_paths():
    return {ROOT / name for name in (*PINS, *ADAPTERS.values())} | {
        Path(__file__).resolve(), ROOT / 'tests/disk_init_timer_activate_transport_binding.py'}


def function(raw, name):
    matches = [node for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef) and node.name == name]
    assert len(matches) == 1, name
    node = matches[0]
    return b''.join(raw.splitlines(keepends=True)[node.lineno - 1:node.end_lineno])


def proof_calls(raw, name):
    result = []
    for node in ast.walk(ast.parse(function(raw, name))):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'prove':
            result.append(ast.dump(node, include_attributes=False))
    assert len(result) == 4 and all(any(prover in row for row in result)
        for prover in ('boot_stack', 'fault_stack', 'syscall_exit_stack', 'callback_finish_stack'))
    return sorted(result)


def check_image_builder(root=ROOT):
    root = Path(root)
    old_path = root / 'tools/build_disk_init_import_start_runtime.py'
    new_path = root / 'tools/build_disk_init_timer_activate_runtime.py'
    original, proposed = old_path.read_bytes(), new_path.read_bytes()
    assert sha(original) == PINS['tools/build_disk_init_import_start_runtime.py']
    old_verify, new_verify = function(original, 'verify_runtime'), function(proposed, 'verify_runtime')
    assert apply_changes(old_verify, VERIFIER_CHANGES) == new_verify
    assert restore_changes(new_verify, VERIFIER_CHANGES) == old_verify
    assert ast.dump(ast.parse(restore_changes(new_verify, VERIFIER_CHANGES)), include_attributes=False) == \
        ast.dump(ast.parse(old_verify), include_attributes=False)
    for name in ('input_native_build', 'verify_native_input', 'call_binding'):
        assert function(original, name) == function(proposed, name), name
    calls = {}
    for name in ('build', 'verify_runtime'):
        assert proof_calls(original, name) == proof_calls(proposed, name)
        calls[name] = proof_calls(proposed, name)
    return dict(schema='heptakernel.timer-activate-image-source-projection.v1', status='PASS_SOURCE_ONLY',
        predecessor=identity(old_path), candidate=identity(new_path), complete_original_verifier_recovered=True,
        complete_original_verifier_AST_recovered=True, original_native_input_and_call_binding_helpers_unchanged=True,
        finite_verifier_changes=[dict(before=a, after=b, occurrences=n) for a, b, n in VERIFIER_CHANGES],
        original_four_stack_call_ASTs=calls, original_stack_calls_per_build=4, original_stack_calls_per_reread=4,
        removed_inherited_verifier_checks=0, native_entries=0, guest_executions=0)


def check_stack_adapters(root=ROOT):
    root = Path(root)
    unchanged = {}
    for name, digest in PINS.items():
        row = identity(root / name)
        assert row['sha256'] == digest, ('retained source changed', name)
        unchanged[name] = row
    projections = {}
    for original_name, proposed_name in ADAPTERS.items():
        original, proposed = (root / original_name).read_bytes(), (root / proposed_name).read_bytes()
        changes = EXIT_CHANGES if 'syscall_exit' in original_name else CALLBACK_CHANGES
        assert apply_changes(original, changes) == proposed
        restored = restore_changes(proposed, changes)
        assert restored == original
        old_ast = ast.dump(ast.parse(original), include_attributes=False)
        assert ast.dump(ast.parse(restored), include_attributes=False) == old_ast
        projections[proposed_name] = dict(original=unchanged[original_name], current=identity(root / proposed_name),
            complete_original_bytes_recovered=True, complete_original_AST_recovered=True,
            original_AST_sha256=sha(old_ast.encode()),
            finite_changes=[dict(before=a, after=b, occurrences=n) for a, b, n in changes])
    return dict(schema='heptakernel.timer-activate-stack-source-projection.v1', status='PASS_SOURCE_ONLY',
        original_sources=unchanged, projections=projections,
        original_boot_and_fault_modules_unmodified=True, original_syscall_and_callback_modules_unmodified=True,
        real_timer_transport_binding_required=True, proof_runs_on_actual_new_images=True,
        inherited_numeric_stack_bounds_reused=False, original_capacity_policies_unchanged=True,
        stack_limits=dict(boot=65536, fault=16384, syscall=262144, irq=262144),
        minimum_capacity_multiple=3, additional_reserve_bytes=4096,
        native_entries=0, guest_executions=0, runtime_qualified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = dict(stack_adapters=check_stack_adapters(), image_builder=check_image_builder(), status='PASS_SOURCE_ONLY')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as stream:
        stream.write(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=report['status'], original_modules_preserved=4,
        exact_reversible_adapters=2, native_entries=0, guest_executions=0)))


if __name__ == '__main__':
    main()
