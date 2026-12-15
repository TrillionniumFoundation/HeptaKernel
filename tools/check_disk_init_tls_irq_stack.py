#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static stack accounting for the unchanged CPL3 timer IRQ in the TLS image.

This remains the original zero-user-GS timer contract. In particular it
does not qualify a timer interrupt following nonzero SET_GS. No image,
privileged subject or deliberately faulting input is executed here.
"""
from __future__ import annotations
import json
from pathlib import Path
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS image IRQ stack custody requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_boot_stack as stack
import check_disk_init_syscall_exit_stack as original_syscall
import disk_init_timer_build_support as timer
import disk_init_tls_dispatch_runtime_build_support as native
import build_disk_init_runtime as original_runtime

sha, identity, require = stack.sha, stack.identity, stack.require
image_binding = original_syscall.image_binding
IRQ_EXPORT = 'native_disk_init_irq_user'
CALLBACK_EXPORT = 'native_disk_init_timer_irq'
LOCK = ROOT / 'compatibility/hia-irq-user-toolchain-lock.json'
ABI = ROOT / 'compatibility/x86-irq-user-abi.json'
DOC = ROOT / 'docs/native-disk-init-tls-runtime-static.md'
GPRS = ('rax','rbx','rcx','rdx','rsi','rdi','rbp','r8','r9','r10','r11','r12','r13','r14','r15')
READ_ONLY = {'cmp','test','rdmsr','cld'}
ORDINARY = {'mov','movabs','test','shr','shl','lea','cmp','and','or','cld','rdmsr'}
CANONICAL_SHA256 = 'bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37'
TIMER_IRQ_SHA256 = 'c181ff79580abcff5906376c08d1d7659aa9bfd4f25c53b36799a4bddd585b3b'


def source_paths():
    return set(stack.source_paths()) | set(original_syscall.source_paths()) | \
        set(timer.source_paths()) | set(native.source_paths()) | \
        set(original_runtime.runtime_source_paths()) | {Path(__file__).resolve(), LOCK, ABI, DOC}


def register_bytes(register, push):
    number = stack.REG64.index(register)
    return (b'\x41' if number >= 8 else b'') + bytes([(0x50 if push else 0x58) + number % 8])


def terminal_bound(instructions, start, upper, callback, symbols):
    """Derive the old entry debt and resolve its one contractual indirect call."""
    prefix = b''.join(register_bytes(name, True) for name in GPRS) + bytes.fromhex('fc 48 89 e0')
    cursor = start
    for name in GPRS:
        ins = instructions.get(cursor)
        wanted = register_bytes(name, True)
        require(ins is not None and ins.raw == wanted and ins.operation == 'push' and ins.operands == name,
                'IRQ entry GPR preservation changed')
        cursor = ins.following
    require(instructions[cursor].raw == b'\xfc' and instructions[cursor].operation == 'cld',
            'IRQ entry does not clear DF after all GPR saves')
    cursor = instructions[cursor].following
    require(instructions[cursor].raw == bytes.fromhex('48 89 e0') and
            instructions[cursor].operation == 'mov' and instructions[cursor].operands == 'rax,rsp',
            'IRQ entry lost its original raw-frame pointer')
    cursor = instructions[cursor].following
    require(cursor == start + len(prefix), 'IRQ capture prefix length changed')
    captured = 5 * 8 + len(GPRS) * 8
    require(captured == 160 and captured % 16 == 0, 'IRQ captured frame or call alignment changed')
    todo = [(cursor, captured, 0, 0)]
    states, traps, calls, returns, flags_pushes, swaps = {}, set(), {}, set(), set(), set()
    maximum = captured
    reachable = set()
    while todo:
        address, debt, domains, call_count = todo.pop()
        state = (debt, domains, call_count)
        if address in states:
            require(states[address] == state, 'IRQ terminal has an inconsistent stack/domain merge')
            continue
        require(start <= address < upper, 'IRQ control leaves its original whole object')
        ins = instructions.get(address)
        require(ins is not None and ins.following <= upper, 'IRQ control is not a complete instruction')
        states[address] = state
        reachable.add(address)
        op, operands = ins.operation, ins.operands
        if op in ('je', 'jne'):
            target = stack.direct_target(ins)
            failure = instructions.get(ins.following)
            require(len(ins.raw) == 2 and target == ins.following + 2 and
                    failure is not None and failure.raw == b'\x0f\x0b',
                    'IRQ guard is not the original local UD2 admission pattern')
            todo.append((target, debt, domains, call_count))
        elif op == 'ud2':
            require(ins.raw == b'\x0f\x0b', 'IRQ synchronous guard encoding changed')
            traps.add(address)
            continue
        elif op == 'pushf':
            require(ins.raw == b'\x9c' and operands == '' and debt == captured,
                    'IRQ flags sampling changed stack depth')
            following = instructions.get(ins.following)
            require(following is not None and following.raw == b'\x5a' and
                    following.operation == 'pop' and following.operands == 'rdx',
                    'IRQ flags sample does not restore its temporary stack word')
            debt += 8
            flags_pushes.add(address)
        elif op == 'pop':
            register = stack.push_pop_register(ins, False)
            if debt == captured + 8:
                require(register == 'rdx' and ins.raw == b'\x5a',
                        'IRQ flag sampling restored a different register')
            else:
                restored = (captured - debt) // 8
                require(domains == 1 and call_count == 1 and 0 <= restored < len(GPRS) and
                        debt == captured - 8 * restored and register == GPRS[-1-restored],
                        'IRQ epilogue does not restore the original GPR order')
            debt -= 8
        elif op == 'swapgs':
            require(ins.raw == b'\x0f\x01\xf8' and operands == '' and
                    ((domains, call_count, debt) == (0, 0, captured) or
                     (domains, call_count, debt) == (1, 1, 40)),
                    'IRQ GS exchange moved outside its original stack/domain boundary')
            domains += 1
            swaps.add(address)
        elif op == 'call':
            require(ins.raw == b'\xff\xd0' and operands == 'rax' and
                    (debt, domains, call_count) == (captured, 1, 0),
                    'IRQ terminal gained an unbound indirect call or unaligned call')
            bound = debt + 8 + callback['bytes']
            calls[address] = dict(address=address, target=symbols[CALLBACK_EXPORT],
                target_name=CALLBACK_EXPORT, caller_debt=debt, return_bytes=8, bound=bound,
                target_bound_by_original_context_and_timer_publication=True)
            maximum = max(maximum, bound)
            call_count += 1
        elif op == 'iretq':
            require(ins.raw == b'\x48\xcf' and operands == '' and
                    (debt, domains, call_count) == (40, 2, 1),
                    'IRQ return does not consume exactly the five original hardware words')
            returns.add(address)
            continue
        elif op in ORDINARY:
            destination = operands.split(',', 1)[0]
            require(op in READ_ONLY or destination not in stack.SP_NAMES | stack.BP_NAMES,
                    'IRQ terminal has an unmodeled stack/frame pointer write')
        else:
            raise stack.ProofError('unknown original IRQ terminal instruction: ' + repr((address, op, operands)))
        require(0 <= debt <= 262144, 'IRQ terminal stack extent exceeded')
        maximum = max(maximum, debt)
        todo.append((ins.following, debt, domains, call_count))
    require(len(calls) == len(returns) == 1 and len(flags_pushes) == len(swaps) == 2,
            'IRQ terminal no longer has its complete original callback and return inventory')
    return dict(hardware_stack_bytes=40, saved_gpr_bytes=120, captured_frame_bytes=captured,
        flags_sampling_peak_bytes=captured + 8, call=list(calls.values())[0],
        terminal_maximum_stack_bytes=maximum, callback_return_bytes=8,
        raw_frame_address=symbols['irq_top']-captured,
        derived_call_stack_alignment=16, normal_iret_sites=sorted(returns),
        flags_push_sites=sorted(flags_pushes), swapgs_sites=sorted(swaps),
        synchronous_trap_sites=sorted(traps), reachable_instructions=len(reachable),
        all_terminal_stack_effects_bound=True, exact_original_entry_prefix_hex=prefix.hex())


def prove(executable, physical_binding, native_build):
    before = {str(path.relative_to(ROOT)): identity(path) for path in sorted(source_paths())}
    frozen_inputs = sha(json.dumps(dict(executable=executable, physical=physical_binding,
        native=native_build), sort_keys=True, separators=(',', ':')).encode())
    require(sha(Path(stack.__file__).read_bytes()) == CANONICAL_SHA256,
            'IRQ stack observer changed the released canonical analyzer')
    require(sha((ROOT / 'src/disk_init_timer_irq.hepta').read_bytes()) == TIMER_IRQ_SHA256,
            'the unchanged zero-user-GS timer source changed')
    timer_source = timer.source_binding()
    require(timer_source['contract']['user_gs_base'] == 0 and
            timer_source['contract']['irq_stack_bytes'] == 262144,
            'original timer hardware contract changed')
    lock = json.loads(LOCK.read_bytes())
    require(lock['schema'] == 'heptakernel.hia-irq-user-toolchain-lock.v1' and
            lock['terminal_text_sha256'] == '0ee90f7dc078281f7caf6f4bb96b9dc7f38642fa7f41421eade1690da5dfa583' and
            lock['raw_frame_bytes'] == lock['restored_frame_bytes'] == 160 and
            lock['frame_alignment'] == 16 and lock['callback_offset'] == 16 and
            lock['state_offset'] == 24 and lock['callback_success_status'] == 0,
            'original native IRQ terminal release changed')
    for key, hash_key in (('overlay', 'overlay_sha256'), ('base_lock', 'base_lock_sha256'),
                          ('abi', 'abi_sha256'), ('entry_source', 'entry_source_sha256')):
        require(sha((ROOT / lock[key]).read_bytes()) == lock[hash_key],
                'original IRQ lock input changed: ' + key)
    native.verify_build(native_build)
    require(native.linked_binding(native_build, executable['linked']['path'],
                                  executable['image']['path']) == executable['executable_binding'],
            'IRQ proof lost complete TLS-image native binding')
    require(original_runtime.physical_binding(executable['linked']['path']) == physical_binding,
            'IRQ proof physical report differs from the original runtime roots')
    s = physical_binding['symbols']
    images, raw_images, rows = image_binding.bind_images(executable, s)
    require(len(rows) == 102, 'IRQ proof requires the complete TLS image')
    spans, names, bound_text = image_binding.bind_native(images, rows, s)
    objects = original_syscall.bind_original_objects(images, rows, s)
    selected_entry = [row for row in objects if IRQ_EXPORT in row['exports']]
    selected_callback = [row for row in objects if CALLBACK_EXPORT in row['exports']]
    require(len(selected_entry) == len(selected_callback) == 1,
            'original IRQ entry or timer callback is not unique')
    entry, callback_object = selected_entry[0], selected_callback[0]
    require(set(entry['exports']) == {IRQ_EXPORT} and not entry['relocations'] and
            entry['original_text_sha256'] == entry['loaded_text_sha256'] == lock['terminal_text_sha256'],
            'IRQ terminal is not the complete unchanged released text')
    require(set(callback_object['exports']) == {CALLBACK_EXPORT} and not callback_object['relocations'],
            'timer callback is not its complete original closed object')
    require(s['irq_top'] - s['irq_stack'] == 262144 and s['irq_top'] % 16 == 0 and
            s['gs_descriptor'] == s['user_context'] == s['irq_top'] and
            s['system_context_end'] <= s['irq_stack'],
            'IRQ stack or descriptor parent geometry changed')
    root_map = {row['name']: row for row in physical_binding['resident_roots']}
    require(root_map['irq_stack'] == dict(name='irq_stack', start=s['irq_stack'],
                end=s['irq_top'], bytes=262144, kind='stack') and
            root_map['irq_state'] == dict(name='irq_state', start=s['irq_state'],
                end=s['irq_state']+256, bytes=256, kind='mutable'),
            'IRQ stack/state roots differ from their complete physical owners')
    raw_start = s['irq_top'] - 160
    require(raw_start % 16 == 0 and s['irq_state'] % 16 == 0 and s['gs_descriptor'] % 16 == 0,
            'IRQ frame or state alignment changed')
    for first, last in ((s['irq_state'], s['irq_state']+256),
                        (s['gs_descriptor'], s['gs_descriptor']+32)):
        require(last <= s['irq_stack'] or s['irq_top'] <= first,
                'IRQ timer state or descriptor overlaps the interrupt stack')
    bindings = dict(
        boot_policy=original_runtime.boot_policy_binding(
            executable['linked']['path'], executable['image']['path'], s),
        timer=original_runtime.timer_binding(
            executable['linked']['path'], executable['image']['path'], s))
    require(bindings['timer']['irq_export'] == IRQ_EXPORT and
            bindings['timer']['callback_export'] == CALLBACK_EXPORT and
            bindings['timer']['raw_frame'] == raw_start,
            'actual IRQ callback publication target changed')
    objdump_name = shutil.which('objdump')
    require(objdump_name is not None, 'objdump required for IRQ stack proof')
    objdump = Path(objdump_name).resolve()
    decoder = identity(objdump)
    interpreter = identity(Path(sys.executable).resolve())
    section = images[0]['sections']['.text']
    start, end = s['syscall_callback'], section['address']+section['size']
    instructions = stack.decode(image_binding.section_bytes(images[0], start, end-start), start, objdump)
    analyzer = stack.Analyzer(instructions, spans, s, -1, 262144-160)
    callback = analyzer.function(s[CALLBACK_EXPORT])
    require(callback['return_sites'] > 0 and not analyzer.handoff_sites,
            'original timer callback does not retain its ordinary return')
    reached, pending = set(), [s[CALLBACK_EXPORT]]
    while pending:
        address = pending.pop()
        if address in reached:
            continue
        require(callback_object['text_base'] <= address <
                callback_object['text_base']+callback_object['text_bytes'],
                'timer callback stack graph leaves its complete original object')
        reached.add(address)
        function = analyzer.functions.get((address, 'native'))
        require(function is not None, 'timer private callee lacks a real stack bound')
        pending.extend(row['target'] for row in function['calls'])
    terminal = terminal_bound(instructions, s[IRQ_EXPORT],
        entry['text_base']+entry['text_bytes'], callback, s)
    maximum = terminal['terminal_maximum_stack_bytes']
    require(maximum == max(168, 160+8+callback['bytes']),
            'IRQ stack components no longer have the original sequential accounting')
    required = maximum * 3 + 4096
    require(required <= 262144, 'IRQ stack lacks the unchanged transitive-bound margin')

    require(identity(objdump) == decoder and identity(Path(sys.executable).resolve()) == interpreter,
            'IRQ stack decoder or interpreter changed')
    require({str(path.relative_to(ROOT)) for path in source_paths()} == set(before),
            'IRQ stack source inventory changed')
    for relative, row in before.items():
        require(identity(ROOT / relative) == row, 'IRQ stack source changed during proof')
    for row in objects:
        require(identity(row['object']['path']) == row['object'], 'IRQ proof original object changed')
    for key, raw in zip(('linked', 'image'), raw_images, strict=True):
        require(Path(executable[key]['path']).read_bytes() == raw, 'IRQ proof original image changed')
    native.verify_build(native_build)
    require(sha(json.dumps(dict(executable=executable, physical=physical_binding,
        native=native_build), sort_keys=True, separators=(',', ':')).encode()) == frozen_inputs,
        'IRQ proof input report changed')
    return dict(schema='heptakernel.disk-init-tls-original-irq-stack-proof.v1', status='PASS',
        scope='original no-error CPL3 timer IRQ with zero user GS, no nesting or asynchronous ownership',
        configured_stack_bytes=262144, minimum_capacity_multiple=3, additional_reserve_bytes=4096,
        maximum_stack_bytes=maximum, required_stack_bytes=required,
        callback_transitive_bound_bytes=callback['bytes'],
        hardware_stack_bytes=40, captured_frame_bytes=160, call_return_bytes=8,
        component_bounds=dict(capture_and_flags=168, callback_call=160+8+callback['bytes']),
        irq_stack_address=s['irq_stack'], irq_top_address=s['irq_top'],
        raw_frame_address=raw_start, native_regions=len(spans), terminal=terminal,
        entry_object=entry, callback_object=callback_object,
        callback_reachable_functions=sorted(reached),
        native_functions=[dict(row, name=names.get(address, 'function@'+hex(address)))
            for (address, mode), row in sorted(analyzer.functions.items())],
        native_synchronous_trap_sites=sorted(analyzer.trap_sites),
        capture_and_callback_roots_disjoint=True, callback_does_not_select_a_return_frame=True,
        original_physical_binding=physical_binding, original_control_bindings=bindings,
        original_timer_source=timer_source, original_irq_lock=identity(LOCK),
        complete_raw_object_binding=objects, complete_native_text_binding=bound_text,
        complete_loaded_text_sha256=sha(section['data']),
        actual_PT_LOAD_and_both_images_bound=True, all_original_objects_reread=True,
        canonical_stack_analyzer_unchanged=True, stack_margin_unchanged=True,
        all_native_direct_calls_analyzed=True, explicitly_bound_indirect_irq_callback_count=1,
        unresolved_indirect_native_calls=0, recursive_calls=0, unknown_stack_mutations=0,
        inconsistent_stack_merges=0, no_stack_handoff=True,
        active_kernel_gs_requires_original_successful_context_setup=True,
        required_inactive_user_gs_base=0, compatible_with_nonzero_user_gs=False,
        nonzero_SET_GS_timer_runtime_qualified=False,
        synchronous_UD2_guards_are_precondition_violations=True,
        hardware_entry_mapping_and_privilege_are_external_preconditions=True,
        no_nmi_nested_irq_fault_or_smp_qualification=True,
        original_irq_return_contract_required=True,
        runtime_qualified=False, default158_qualified=False, guest_executions=0,
        privileged_host_executions=0, changed_image_executions=0, full_linux_acceptance='HOLD',
        images={key: executable[key] for key in ('linked','image')},
        decoder=decoder, interpreter=interpreter, source_inputs=before,
        all_inputs_reread=True)
