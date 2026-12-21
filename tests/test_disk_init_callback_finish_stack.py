#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline controls for callback completion transport and stack qualification."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-completion stack controls require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import check_disk_init_callback_finish_stack as proof
import check_disk_init_callback_dispatch_stack as dispatch_proof
import test_disk_init_syscall_exit_stack as fixtures


def run_controls(runtime_report, output):
    selected_proof = proof
    runtime_report, output = Path(runtime_report).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-callback-finish-stack-controls.v1',
        status='FAIL', runtime_qualified=False, guest_executions=0,
        changed_images_executed=0, full_linux_acceptance='HOLD')
    try:
        original = runtime_report.read_bytes()
        built = runtime.verify_runtime(runtime_report)
        dispatch = built['native']['schema'] == 'heptakernel.disk-init-callback-dispatch-runtime-native-build.v1'
        if dispatch:
            selected_proof = dispatch_proof
        executable, physical = built['executable'], built['physical_binding']
        baseline = selected_proof.prove(executable, physical)
        assert baseline == built['callback_finish_stack_proof']
        assert baseline['status'] == 'PASS'
        assert baseline['initial_stack_bytes'] == 224
        if dispatch:
            assert baseline['finish_peak_stack_bytes'] == 224+8+baseline['dispatch_provider_call']['bound']
            assert baseline['dispatch_peak_stack_bytes'] == 224+8+baseline['dispatch_transitive_bound_bytes']
            assert baseline['callback_dispatch_transport_bound'] is True
            assert baseline['original_finish_provider_shared'] is True
        else:
            assert baseline['finish_peak_stack_bytes'] == 224+8+baseline['finish_transitive_bound_bytes']
            assert baseline['callback_finish_transport_bound'] is True
        assert baseline['required_stack_bytes'] == 3*baseline['maximum_stack_bytes']+4096 <= 262144
        assert baseline['transport']['stack_debt_after_ret'] == 160
        assert baseline['transport']['callback_entry_debt_after_epilogue'] == 168
        assert baseline['captured_frame_return_restored'] is True
        assert baseline['ordinary_user_return_qualified'] is False
        fixtures.write_json(output/'proof.json', baseline)
        previous = None if dispatch else proof.prior.prove(executable, physical)
        paths = selected_proof.source_paths() | {Path(__file__).resolve(), Path(fixtures.__file__).resolve()}
        sources = {str(path.relative_to(ROOT)): proof.identity(path) for path in sorted(paths)}
        for name, receipt in sources.items():
            target = output/'inputs'/name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT/name).read_bytes()
            assert proof.sha(raw) == receipt['sha256']
            target.write_bytes(raw)
        controls = []

        def reject(name, patches=(), *, symbol=None, both=True, complete=False):
            altered_symbols = None
            changed_physical = copy.deepcopy(physical)
            if symbol is not None:
                altered_symbols = {symbol: physical['symbols'][symbol]+1}
                changed_physical['symbols'].update(altered_symbols)
            changed = fixtures.changed_images(output, name, executable, patches,
                                             both=both, symbols=altered_symbols)
            try:
                if complete or dispatch:
                    selected_proof.prove(changed, changed_physical)
                else:
                    images, _, _ = proof.image_binding.bind_images(changed, changed_physical['symbols'])
                    proof.bind_transport(images, changed_physical['symbols'], previous)
            except (proof.stack.ProofError, AssertionError) as error:
                reason = str(error)
            else:
                raise AssertionError(('changed callback-completion input accepted', name))
            result = dict(name=name, status='REJECT', reason=reason,
                stage='complete_proof' if complete or dispatch else 'transport_binding',
                changed_images_executed=0, guest_executions=0,
                independent_control_has_no_runtime_admission_credit=True,
                images={key: changed[key] for key in ('linked', 'image')})
            fixtures.write_json(output/name/'result.json', result)
            controls.append(result)

        parts = dict(baseline['transport']['parts'])
        if dispatch:
            transport = baseline['dispatch_transport']['parts']
            for name in ('frame_root', 'frame_length', 'runtime_root', 'runtime_length', 'frame_scalar'):
                parts[name] = transport['dispatch_'+name]
            parts['native_call'] = transport['dispatch_call']
            comparison, branch = transport['refusal_comparison'], transport['refusal_branch']
            assert comparison['address']+len(bytes.fromhex(comparison['hex'])) == branch['address']
            parts['status_guard'] = dict(address=comparison['address'], hex=comparison['hex']+branch['hex'])

        def patch_part(name, part, offset, replacement, **options):
            row = parts[part]
            old = bytes.fromhex(row['hex'])[offset:offset+len(replacement)]
            assert old != replacement and len(old) == len(replacement)
            reject(name, [(row['address']+offset, old, replacement)], **options)

        apply_controls(patch_part, reject, parts,
            guard_symbol='callback_dispatch_guard_return' if dispatch else 'callback_finish_guard_return')
        controls.extend(policy_controls(output, selected_proof))
        assert len(controls) == 19
        assert runtime_report.read_bytes() == original
        for name, receipt in sources.items():
            assert proof.identity(ROOT/name) == receipt
            assert proof.sha((output/'inputs'/name).read_bytes()) == receipt['sha256']
        report.update(status='PASS', runtime_report=proof.identity(runtime_report),
            proof=proof.identity(output/'proof.json'), complete_original_proof_passes=1,
            rejection_controls=len(controls), controls=controls, source_inputs=sources,
            all_inputs_reread=True, callback_kind='native-dispatch' if dispatch else 'legacy')
    except BaseException as error:
        report.update(error=repr(error))
        raise
    finally:
        fixtures.write_json(output/'report.json', report)
    print(json.dumps({key: report[key] for key in ('status', 'rejection_controls', 'guest_executions')}))
    return report


def apply_controls(patch_part, reject, parts, guard_symbol='callback_finish_guard_return'):
    for part in ('frame_root', 'runtime_root', 'restore_frame'):
        raw = bytes.fromhex(parts[part]['hex'])
        displacement = struct.unpack_from('<i', raw, 3)[0]
        patch_part('wrong-'+part, part, 3, struct.pack('<i', displacement+8))
    patch_part('wrong-frame-length', 'frame_length', 1, struct.pack('<I', 159))
    patch_part('wrong-runtime-length', 'runtime_length', 1, struct.pack('<I', 511))
    patch_part('wrong-frame-scalar', 'frame_scalar', 2, b'\xf0')
    patch_part('wrong-completion-target', 'native_call', 1,
        struct.pack('<i', struct.unpack_from('<i', bytes.fromhex(parts['native_call']['hex']), 1)[0]+1),
        complete=True)
    patch_part('truncated-status-guard', 'status_guard', 0, b'\x90')
    patch_part('inverted-status-guard', 'status_guard', 4, b'\x84')
    patch_part('missing-frame-reload', 'restore_frame', 0, b'\x90'*7)
    patch_part('wrong-stack-restoration', 'restore_alignment', 3, b'\x10')
    patch_part('wrong-first-restored-register', 'pop_r15', 1, b'\x5e')
    patch_part('missing-callback-ret', 'callback_ret', 0, b'\x90')
    patch_part('only-linked-image-changed', 'frame_length', 1, struct.pack('<I', 161), both=False)
    reject('shifted-guard-symbol', symbol=guard_symbol)
    reject('shifted-return-symbol', symbol='callback_finish_return_end')


def policy_controls(output, selected_proof=proof):
    controls = []
    for name, field, value in (
        ('reduced-capacity-margin', 'minimum_capacity_multiple', 1),
        ('unproved-iret-credit', 'ordinary_user_return_qualified', True),
        ('omitted-frame-restoration', 'restore_captured_frame_to_rax', False),
    ):
        directory = output/name
        directory.mkdir()
        original_policy = selected_proof.POLICY
        policy = json.loads(original_policy.read_bytes())
        policy[field] = value
        fixtures.write_json(directory/'policy.json', policy)
        try:
            selected_proof.POLICY = directory/'policy.json'
            try:
                selected_proof.load_policy()
            except proof.stack.ProofError as error:
                reason = str(error)
            else:
                raise AssertionError(('changed callback-completion policy accepted', name))
        finally:
            selected_proof.POLICY = original_policy
        result = dict(name=name, status='REJECT', stage='policy', reason=reason,
                      changed_images_executed=0, guest_executions=0)
        fixtures.write_json(directory/'result.json', result)
        controls.append(result)
    return controls


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    run_controls(args.runtime_report, args.output)
