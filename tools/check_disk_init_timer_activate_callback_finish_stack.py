#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind normal callback completion through RET to native capture, including stack use.

The terminal-exit proof includes the dispatcher and retains its original
capacity policy. Native IRET, asynchronous entry and nested entry remain
separate qualification obligations.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-completion stack qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_timer_activate_syscall_exit_stack as prior
import disk_init_callback_finish_build_support as component

stack, image_binding = prior.stack, prior.image_binding
sha, identity, require = prior.sha, prior.identity, prior.require
FINISH_EXPORT = component.EXPORT
SCHEMA = 'heptakernel.disk-init-callback-finish-stack-proof.v1'
POLICY = ROOT / 'compatibility/disk-init-callback-finish-stack-abi.json'
LABELS = {
    'callback_finish_arguments_site', 'callback_finish_call_site',
    'callback_finish_call_return', 'callback_finish_guard_return',
    'callback_finish_restore_frame_site', 'callback_finish_restore_return',
    'callback_finish_return_end', FINISH_EXPORT,
}


def source_paths():
    return set(prior.source_paths()) | set(component.source_paths()) | {
        Path(__file__).resolve(), POLICY,
        ROOT / 'tests/test_disk_init_callback_finish_stack.py',
        ROOT / 'docs/native-disk-init-callback-finish-runtime.md',
    }


def load_policy():
    policy = json.loads(POLICY.read_bytes())
    require(policy['schema'] == 'heptakernel.disk-init-callback-finish-stack-abi.v1',
            'unknown callback-completion stack policy')
    require(policy['scope'] == 'single-BSP normal SYSCALL callback completion through RET to native capture',
            'callback-completion scope changed')
    require((policy['syscall_stack_bytes'], policy['minimum_capacity_multiple'],
             policy['additional_reserve_bytes'], policy['expected_callback_debt']) ==
            (262144, 3, 4096, 224), 'callback-completion stack reservation or margin changed')
    require(policy['required_exit_kind'] == prior.KINDS[1] and
            policy['required_observation_kind'] == prior.CALLBACK_KINDS[1],
            'callback-completion predecessor kind changed')
    binding = component.source_binding()
    require(policy['source_sha256'] == binding['source']['sha256'],
            'callback-completion source pin changed')
    require(policy['export'] == FINISH_EXPORT and policy['root_bytes'] == [160, 512] and
            policy['machine_argument_words'] == 5, 'callback-completion ABI changed')
    require(policy['epilogue_pop_order'] == list(reversed(prior.SAVED)),
            'callback-completion saved-register order changed')
    for name in ('restore_captured_frame_to_rax', 'full_u64_status_guard',
                 'existing_terminal_exit_proof_required', 'all_native_objects_bound'):
        require(policy[name] is True, 'missing callback-completion obligation: ' + name)
    for name in ('ordinary_user_return_qualified', 'irq_or_nested_entry_qualified',
                 'runtime_qualified', 'privileged_host_execution'):
        require(policy[name] is False, 'unsupported callback-completion credit: ' + name)
    require(policy['guest_executions'] == 0 and policy['full_linux_acceptance'] == 'HOLD',
            'unexpected callback-completion execution credit')
    return policy, binding


def bind_transport(images, symbols, previous):
    s = symbols
    require(LABELS <= set(s), 'missing callback-completion symbols')
    for image in images:
        require(LABELS <= set(image['symbols']) and all(
            image['symbols'][name]['value'] == s[name] and
            image['symbols'][name]['section'] == image['sections']['.text']['index']
            for name in LABELS), 'callback-completion symbol receipt differs from actual ELF')
    if previous['actual_dispatch_kind']==prior.DISPATCH_KINDS[1]:
        transport=prior.dispatch_transport.bind_parsed(images,s)
        assert transport==previous['callback']['dispatch_transport']
        debt=previous['initial_stack_bytes']
        restored=debt+sum(row.get('stack_change',0) for row in transport['parts'].values())
        require(restored==previous['captured_frame_bytes']==160,
                'dispatcher epilogue does not restore the captured frame stack')
        return dict(transport,captured_frame_address=s['syscall_top']-160,
            callback_entry_debt_after_epilogue=restored+8,stack_debt_after_ret=restored,
            scalar_copied_from_actual_frame_root=True,
            terminal_and_bridge_refusal_skip_completion=True,
            same_stack_component_refusal_bound=True)
    refusal = previous['callback']['refusal_branch']
    base = s['callback_finish_arguments_site']
    require(base == refusal['address'] + len(bytes.fromhex(refusal['hex'])),
            'callback completion is not adjacent to bridge success')
    code, parts, emit, rip = prior.sequence(base)
    rip('frame_root', bytes.fromhex('48 8b 3d'), s['captured_frame'])
    emit('frame_length', b'\xbe' + struct.pack('<I', 160))
    rip('runtime_root', bytes.fromhex('48 8d 15'), s['exec_fetch_context'])
    emit('runtime_length', b'\xb9' + struct.pack('<I', 512))
    emit('frame_scalar', bytes.fromhex('49 89 f8'))
    require(len(code) == 27 and base + len(code) == s['callback_finish_call_site'] and
            s['callback_finish_call_return'] == s['callback_finish_call_site'] + 5,
            'callback-completion call boundary changed')
    emit('native_call', b'\xe8' + struct.pack('<i',
         s[FINISH_EXPORT] - s['callback_finish_call_return']), target=s[FINISH_EXPORT])
    emit('status_guard', bytes.fromhex('48 85 c0 0f 85') + struct.pack('<i',
         s['fatal_status'] - s['callback_finish_call_return'] - 9), target=s['fatal_status'])
    require(base + len(code) == s['callback_finish_guard_return'] ==
            s['callback_finish_restore_frame_site'], 'callback-completion status guard boundary changed')
    rip('restore_frame', bytes.fromhex('48 8b 05'), s['captured_frame'])
    require(base + len(code) == s['callback_finish_restore_return'],
            'callback-completion frame reload boundary changed')
    debt = previous['initial_stack_bytes']
    emit('restore_alignment', bytes.fromhex('48 83 c4 08'), stack_change=-8)
    debt -= 8
    for register in reversed(prior.SAVED):
        index = stack.REG64.index(register)
        raw = (b'\x41' if index >= 8 else b'') + bytes([0x58 + index % 8])
        emit('pop_' + register, raw, stack_change=-8)
        debt -= 8
    require(debt == previous['callback_entry_debt'], 'callback epilogue does not restore entry RSP')
    emit('callback_ret', b'\xc3', stack_change=-8)
    debt -= 8
    require(debt == previous['captured_frame_bytes'], 'callback RET does not restore captured-frame RSP')
    require(base + len(code) == s['callback_finish_return_end'] == s['process_exit'],
            'unbound bytes remain after callback-completion RET')
    for image in images:
        require(image_binding.section_bytes(image, base, len(code)) == code,
                'callback-completion transport or saved-register epilogue changed')
    return dict(site=base, end=base+len(code), bytes=len(code), hex=code.hex(), parts=parts,
        call_target=s[FINISH_EXPORT], call_return=s['callback_finish_call_return'],
        status_bits=64, argument_words=5, frame_bytes=160, runtime_bytes=512,
        returned_frame_register='rax', captured_slot=s['captured_frame'],
        captured_frame_address=s['syscall_top']-160,
        callback_entry_debt_after_epilogue=previous['callback_entry_debt'],
        stack_debt_after_ret=debt, scalar_copied_from_actual_frame_root=True,
        terminal_and_bridge_refusal_skip_completion=True,
        same_stack_component_refusal_bound=True, epilogue_pop_order=list(reversed(prior.SAVED)))


def prove(executable, physical_binding, *, expected_dispatch_kind=prior.DISPATCH_KINDS[1]):
    """Check exact native bytes; the complete runtime must also verify its custody."""
    before = {str(p.relative_to(ROOT)): identity(p) for p in sorted(source_paths())}
    policy, binding = load_policy()
    input_hash = sha(json.dumps(dict(executable=executable, physical=physical_binding),
                               sort_keys=True, separators=(',', ':')).encode())
    previous = prior.prove(executable, physical_binding,
        expected_exit_kind=policy['required_exit_kind'],
        expected_callback_kind=policy['required_observation_kind'],expected_dispatch_kind=expected_dispatch_kind)
    require(previous['initial_stack_bytes'] == policy['expected_callback_debt'],
            'derived callback stack debt changed')
    symbols = physical_binding['symbols']
    images, raw_images, rows = image_binding.bind_images(executable, symbols)
    transport = bind_transport(images, symbols, previous)
    spans, names, bound_text = image_binding.bind_native(images, rows, symbols)
    owners = [row for row in previous['complete_raw_object_binding'] if FINISH_EXPORT in row['exports']]
    require(len(owners) == 1 and not owners[0]['relocations'],
            'callback-completion original object is not unique and import-free')
    objdump_name = shutil.which('objdump')
    require(objdump_name is not None, 'objdump is required for callback-completion stack proof')
    objdump = Path(objdump_name).resolve()
    decoder = identity(objdump)
    interpreter = identity(Path(sys.executable).resolve())
    section = images[0]['sections']['.text']
    instructions = stack.decode(section['data'], section['address'], objdump)
    debt = previous['initial_stack_bytes']
    analyzer = stack.Analyzer(instructions, spans, symbols, -1, policy['syscall_stack_bytes']-debt)
    finish = analyzer.function(symbols[FINISH_EXPORT])
    require(finish['return_sites'] > 0 and not analyzer.handoff_sites,
            'callback-completion export lacks an ordinary return')
    finish_peak = debt + 8 + (previous['dispatch_transitive_bound_bytes']
        if previous['actual_dispatch_kind']==prior.DISPATCH_KINDS[1] else finish['bytes'])
    bounds = dict(previous['component_bounds'], normal_callback_completion=finish_peak)
    maximum = max(bounds.values())
    required = maximum * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes']
    require(required <= policy['syscall_stack_bytes'], 'callback-completion stack margin exhausted')
    require(identity(objdump) == decoder and identity(Path(sys.executable).resolve()) == interpreter,
            'callback-completion analysis tools changed')
    require(set(before) == {str(p.relative_to(ROOT)) for p in source_paths()},
            'callback-completion source inventory changed')
    for name, receipt in before.items():
        require(identity(ROOT/name) == receipt, 'callback-completion source changed during proof: ' + name)
    for row in previous['complete_raw_object_binding']:
        require(identity(row['object']['path']) == row['object'], 'callback-completion native input changed')
    for name, raw in zip(('linked', 'image'), raw_images, strict=True):
        require(Path(executable[name]['path']).read_bytes() == raw, 'callback-completion image changed')
    require(input_hash == sha(json.dumps(dict(executable=executable, physical=physical_binding),
            sort_keys=True, separators=(',', ':')).encode()), 'callback-completion receipts changed')
    return make_report(policy, binding, previous, transport, finish, finish_peak,
        bounds, maximum, required, owners[0], spans, names, bound_text, analyzer,
        before, executable, decoder, interpreter)


def make_report(policy, binding, previous, transport, finish, finish_peak,
                bounds, maximum, required, owner, spans, names, bound_text,
                analyzer, before, executable, decoder, interpreter):
    return dict(schema=SCHEMA, status='PASS', scope=policy['scope'],
        timer_activation_transport=previous['timer_activation_transport'],
        exact_stack_source_projection=previous['exact_stack_source_projection'],
        baseline_runtime_verification_required=True,
        original_terminal_exit_proof_sha256=sha(json.dumps(previous, sort_keys=True,
            separators=(',', ':')).encode()),
        callback_finish_transport_bound=True, captured_frame_return_restored=True,
        callback_dispatch_transport_bound=previous['actual_dispatch_kind']==prior.DISPATCH_KINDS[1],
        dispatch_kind=previous['actual_dispatch_kind'],
        dispatch_transitive_bound_bytes=previous['dispatch_transitive_bound_bytes'],
        transport=transport, source_binding=binding, complete_original_object=owner,
        configured_stack_bytes=policy['syscall_stack_bytes'], initial_stack_bytes=previous['initial_stack_bytes'],
        finish_transitive_bound_bytes=finish['bytes'], finish_peak_stack_bytes=finish_peak,
        standalone_finish_provider_peak_stack_bytes=previous['initial_stack_bytes']+8+finish['bytes'],
        component_bounds=bounds, maximum_stack_bytes=maximum, required_stack_bytes=required,
        minimum_capacity_multiple=policy['minimum_capacity_multiple'],
        additional_reserve_bytes=policy['additional_reserve_bytes'],
        remaining_stack_bytes=policy['syscall_stack_bytes']-maximum,
        finish_functions=[dict(row, name=names.get(address, 'function@'+hex(address)))
            for (address, mode), row in sorted(analyzer.functions.items())],
        native_regions=len(spans), complete_native_text_binding=bound_text,
        native_reachable_instructions=len(analyzer.decoded_reachable),
        synchronous_trap_sites=sorted(analyzer.trap_sites),
        ordinary_callback_ret_bound=True, ordinary_user_return_qualified=False,
        irq_or_nested_entry_qualified=False, runtime_qualified=False,
        guest_executions=0, privileged_host_executions=0, changed_image_executions=0,
        full_linux_acceptance='HOLD', unchanged_terminal_exit_checker=False,
        unchanged_terminal_exit_capacity_policy=True,
        unchanged_boot_and_fault_policies=True, all_inputs_reread=True,
        preconditions=prior.load_policy()['preconditions'][:6] + [
            'The captured-frame slot stays unchanged between observer, bridge, completion and reload.',
            'Bridge success preserves the caller-owned captured frame and runtime roots.'],
        limitations=[
            'The bound ends at callback RET; native frame validation and IRET to CPL3 are separate.',
            'Stack depth and exact transport do not establish compiler correctness or memory safety.',
            'Further faults, IRQ/NMI, nested entry, SMP and reentrant ownership are outside scope.'],
        images={name: executable[name] for name in ('linked', 'image')},
        source_inputs=before, policy=before[str(POLICY.relative_to(ROOT))],
        decoder=decoder, interpreter=interpreter)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    import build_disk_init_timer_activate_runtime as runtime
    report = dict(schema=SCHEMA, status='FAIL', runtime_qualified=False,
                  guest_executions=0, full_linux_acceptance='HOLD')
    try:
        raw = args.runtime_report.read_bytes()
        built = runtime.verify_runtime(args.runtime_report)
        report = prove(built['executable'], built['physical_binding'])
        require(args.runtime_report.read_bytes() == raw, 'runtime report changed during qualification')
        for relative, receipt in built['source_inputs'].items():
            require(identity(ROOT/relative) == receipt, 'runtime source changed during qualification')
            require(sha((Path(built['output'])/'inputs'/relative).read_bytes()) == receipt['sha256'],
                    'retained runtime source changed during qualification')
        for receipt in built['tools'].values():
            require(identity(receipt['path']) == receipt, 'runtime tool changed during qualification')
        report['original_runtime_verified'] = True
        report['original_runtime_source_and_tool_receipts_reread'] = True
        report['runtime_report'] = identity(args.runtime_report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True)+'\n')
    print(json.dumps({key: report[key] for key in ('status', 'finish_transitive_bound_bytes',
        'maximum_stack_bytes', 'required_stack_bytes', 'configured_stack_bytes')}))


if __name__ == '__main__':
    main()
