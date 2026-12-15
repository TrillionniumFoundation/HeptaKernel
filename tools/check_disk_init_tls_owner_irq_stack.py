#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the 103-object timer IRQ and its conditional IF-closed syscall premise.

Only original image bytes are decoded. The separate complete 103-object syscall proof
retains every original 102-object call-path and stack rule. Its full native
inventory, the new IRQ proof and the 21-byte adapter are all bound to these
same image files. No runtime, interrupt delivery or task authority is inferred
from a static successful result.
"""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS owner IRQ stack proof requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_boot_stack as stack
import check_disk_init_tls_irq_stack as old_irq
import check_disk_init_tls_owner_syscall_stack as syscall
import disk_init_tls_timer_binding as wiring
import disk_init_tls_timer_build_support as component

sha, identity, require = stack.sha, stack.identity, stack.require
image_binding = syscall.image_binding
IRQ_EXPORT = old_irq.IRQ_EXPORT
CALLBACK_EXPORT = wiring.ADAPTER
PROVIDER = wiring.PROVIDER
GPRS, READ_ONLY, ORDINARY = old_irq.GPRS, old_irq.READ_ONLY, old_irq.ORDINARY
register_bytes = old_irq.register_bytes
POLICY = ROOT / 'compatibility/disk-init-tls-owner-irq-stack-abi.json'
DOC = ROOT / 'docs/native-disk-init-tls-timer-runtime-draft.md'
SCHEMA = 'heptakernel.disk-init-tls-owner-irq-stack-proof.v1'
SOURCE_PINS = json.loads(r'''{
  "tools/check_disk_init_tls_irq_stack.py": {
    "bytes": 19107,
    "sha256": "12a33613d17531b50e01f413af6600262b2d45d881b638442c4dcf5260d9df95"
  },
  "tools/check_disk_init_tls_syscall_stack.py": {
    "bytes": 26701,
    "sha256": "758d5bd3b216f9e5c3e5de5783e69e74f08a530e96f1c061251f13ed13d79db7"
  },
  "tools/check_disk_init_tls_owner_syscall_stack.py": {
    "bytes": 52904,
    "sha256": "05054da80bf0e1e13cabafb6d2a3e288324ebfed185a44b7fad85f5b18da0cdb"
  },
  "tools/disk_init_tls_timer_binding.py": {
    "bytes": 34368,
    "sha256": "37211df8e4b0cba8f61eb06dc038058fdebdeecaf69596076c79c63942d08d3a"
  },
  "tools/check_disk_init_boot_stack.py": {
    "bytes": 32251,
    "sha256": "bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37"
  },
  "tools/check_hia_kernel_tls_stack.py": {
    "bytes": 33277,
    "sha256": "5ca7c09a8a166efbf10928fa3de535ea7379de6705738e9b48a2070ecedcd895"
  }
}''')
FORBIDDEN_IF_PATH = frozenset(('sti','popf','popfd','popfq','iret','iretd','iretq',
                             'sysret','sysretd','sysretq','sysexit','sysenter','syscall'))


def source_paths():
    return set(old_irq.source_paths()) | set(syscall.source_paths()) | \
        set(wiring.source_paths()) | set(component.source_paths()) | {
            Path(__file__).resolve(), POLICY, DOC}


def load_policy():
    policy = json.loads(POLICY.read_bytes())
    require(policy['schema'] == 'heptakernel.disk-init-tls-owner-irq-stack-abi.v1' and
            policy['status'] == 'STATIC_PROOF_SOURCE_DRAFT' and policy['kind'] == wiring.KIND,
            'unknown versioned timer IRQ proof contract')
    require(policy['native_objects'] == 103 and policy['preserved_prefix_objects'] == 102,
            'timer IRQ native inventory changed')
    require((policy['irq_stack_bytes'],policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'],
             policy['hardware_frame_bytes'],policy['saved_gpr_bytes'],policy['flags_peak_bytes'],
             policy['terminal_to_adapter_return_bytes'],policy['adapter_alignment_bytes'],
             policy['adapter_to_provider_return_bytes']) == (262144,3,4096,40,120,168,8,8,8),
            'timer IRQ stack extent or accounting changed')
    require(policy['complete_irq_formula'] == 'max(168, 184 + actual provider C)',
            'timer IRQ maximum formula changed')
    require(policy['source_pins'] == SOURCE_PINS, 'timer IRQ prerequisite identities changed')
    for name,row in SOURCE_PINS.items():
        raw = (ROOT/name).read_bytes()
        require(len(raw) == row['bytes'] and sha(raw) == row['sha256'],
                'timer IRQ prerequisite source changed: '+name)
    require(Path(stack.__file__).resolve() == ROOT/'tools/check_disk_init_boot_stack.py' and
            Path(syscall.stack.__file__).resolve() == ROOT/'tools/check_hia_kernel_tls_stack.py' and
            stack is not syscall.stack, 'timer canonical and typed analyzers are not explicitly separate')
    helper = component._python_function(Path(old_irq.__file__).read_bytes(),'terminal_bound')
    expected = policy['terminal_helper']
    require(len(helper) == expected['bytes'] == 6441 and sha(helper) == expected['sha256'] ==
            '2e6d0f4a96397af19baa81ee8e202214902110cf7fb66d36a8821cddb6f41024',
            'old IRQ terminal proof body changed')
    require(component._python_function(Path(__file__).read_bytes(),'terminal_bound') == helper,
            'new IRQ terminal proof weakened an original stack or return rule')
    require(expected['body_unchanged'] and not expected['old_module_mutated'] and
            expected['own_callback_export'] == CALLBACK_EXPORT == wiring.ADAPTER,
            'new IRQ callback resolution changed')
    exclusion = policy['interrupt_exclusion']
    require(exclusion['required_fmask'] == 292608 and exclusion['required_mask'] == 1536 and
            exclusion['required_fmask'] & exclusion['required_mask'] == 1536,
            'IF/DF exclusion lost original FMASK')
    require(set(exclusion['forbidden_before_final_capture_return']) == FORBIDDEN_IF_PATH and
            exclusion['all_bound_native_objects'] == exclusion['complete_syscall_inventory'] == 103 and
            exclusion['preserved_tls_prefix_native_objects'] == 102 and
            exclusion['added_timer_must_be_unreachable_from_syscall'] and
            exclusion['original_capture_one_final_iretq_only'],
            'conditional callback IF exclusion obligations changed')
    scope = policy['scope']
    require(scope['source_only'] and not scope['proof_executed'] and
            scope['provider_calls'] == scope['guest_boots'] == 0 and
            scope['full_linux_acceptance'] == 'HOLD', 'timer source proof mislabeled as execution')
    require(all(scope[name] is False for name in ('actual_interrupt_delivery_qualified',
            'current_task_authority_proved','nonzero_SET_GS_timer_runtime_qualified',
            'default158_qualified','runtime_qualified')), 'timer source scope changed')
    require(len(policy['required_external_preconditions']) == 6, 'timer external premises changed')
    return policy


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


def if_closed_graph(instructions, spans, symbols, syscall_proof, objects, timer_object):
    """Recompute every real callback callee and inspect the complete capture.

    The return value is a conditional instruction-exclusion proof. It does not
    establish that the hardware setup succeeded or that arbitrary user code
    obeys the bounded selector/GS contract.
    """
    require(syscall_proof['status'] == 'PASS' and syscall_proof['native_regions'] == 103 and
            syscall_proof['actual_tls_kind'] == wiring.prefix.KIND,
            'IF exclusion lacks the complete 103-object syscall proof')
    require(syscall_proof['initial_stack_bytes'] == 224 and
            syscall_proof['normal_callback_ret_bound'] and
            syscall_proof['normal_callback_returned_frame_address'] == symbols['syscall_top'] - 160,
            'IF exclusion lost actual callback frame/return ownership')
    require(syscall_proof['msr_setup']['fmask'] == 292608 and
            syscall_proof['msr_setup']['if_and_df_cleared_by_original_setup'],
            'IF exclusion lacks the original fixed FMASK transport')
    analyzer = syscall.stack.Analyzer(instructions,spans,symbols,-1,262144-224)
    expected = {}
    for row in syscall_proof['functions']:
        key = (row['start'],row['mode'])
        require(key not in expected and row['mode'] in ('native','boot'),
                'syscall function inventory contains duplicate or unknown entries')
        observed = analyzer.function(row['start'],row['mode'])
        wanted = {name:row[name] for name in observed}
        require(wanted == observed, 'syscall native graph or stack differs in complete 103-object analysis')
        expected[key] = observed
    require(set(analyzer.functions) == set(expected) and not analyzer.handoff_sites,
            'IF exclusion discovered a new unaccounted syscall function or stack handoff')
    require(sorted(analyzer.trap_sites) == syscall_proof['synchronous_trap_sites'],
            'IF exclusion synchronous admission boundaries changed')
    first,last = timer_object['text_base'],timer_object['text_base']+timer_object['text_bytes']
    require(not any(first <= address < last for address in analyzer.decoded_reachable),
            'IRQ-only timer is unexpectedly reachable from the syscall graph')
    forbidden = [dict(address=address,operation=instructions[address].operation,
                      operands=instructions[address].operands,bytes=instructions[address].raw.hex())
                 for address in sorted(analyzer.decoded_reachable)
                 if instructions[address].operation in FORBIDDEN_IF_PATH]
    require(not forbidden, 'reachable syscall native code can enable IF or return through another privilege boundary')
    assembly_lo,assembly_hi = symbols['syscall_callback'],symbols['halt_forever']+4
    assembly = [row for address,row in sorted(instructions.items()) if assembly_lo <= address < assembly_hi]
    require(assembly and assembly[0].address == assembly_lo and assembly[-1].following == assembly_hi,
            'IF exclusion callback assembly interval is incomplete')
    require(not any(row.operation in FORBIDDEN_IF_PATH for row in assembly),
            'callback/exit/fatal assembly enables IF or contains a premature privileged return')
    captures = [row for row in objects if syscall.CAPTURE_EXPORT in row['exports']]
    require(len(captures) == 1, 'IF exclusion capture object is not unique')
    capture = captures[0]
    release = syscall_proof['capture_release']
    require((capture['object']['path'],capture['object']['sha256'],capture['text_base'],
             capture['text_bytes'],capture['original_text_sha256'],capture['loaded_text_sha256']) ==
            (release['object_path'],release['object_sha256'],release['text_base'],
             release['text_bytes'],release['original_text_sha256'],release['original_text_sha256']),
            'IF exclusion capture is not the original complete released text')
    low,high = capture['text_base'],capture['text_base']+capture['text_bytes']
    decoded_capture = [row for address,row in sorted(instructions.items()) if low <= address < high]
    require(decoded_capture and decoded_capture[0].address == low and decoded_capture[-1].following == high,
            'IF exclusion did not decode the complete capture object')
    final_returns = [row for row in decoded_capture if row.operation in FORBIDDEN_IF_PATH]
    require(len(final_returns) == 1 and final_returns[0].operation == 'iretq' and
            final_returns[0].raw == bytes.fromhex('48 cf') and final_returns[0].operands == '' and
            final_returns[0].address == high-4 and
            instructions[high-2].raw == bytes.fromhex('0f 0b') and instructions[high-2].following == high,
            'capture has an IF-changing operation before its original final IRETQ and terminal UD2')
    calls = [row for row in decoded_capture if row.operation == 'call']
    require(len(calls) == 1 and calls[0].address == syscall_proof['entry']['callback_call'] and
            calls[0].following == syscall_proof['entry']['callback_return'] and
            calls[0].raw == bytes.fromhex('ff d0') and calls[0].operands == 'rax',
            'capture gained another unbound callback call')
    require(not any(row.operation == 'ret' for row in decoded_capture),
            'capture gained an ordinary return instead of its original final IRETQ')
    return dict(schema='heptakernel.disk-init-tls-callback-if-exclusion.v1',status='PASS',
        native_inventory_bound=103,complete_syscall_inventory=103,preserved_tls_prefix_native_objects=102,
        actual_native_functions=len(analyzer.functions),
        actual_reachable_native_instructions=len(analyzer.decoded_reachable),
        recomputed_functions=[dict(key=list(key),**value) for key,value in sorted(analyzer.functions.items())],
        reachable_native_addresses=sorted(analyzer.decoded_reachable),
        callback_assembly=dict(address=assembly_lo,bytes=assembly_hi-assembly_lo,
            decoded_instructions=len(assembly),source_bound_by_complete_original_callback=True),
        capture_whole_object=capture,sole_final_iretq=final_returns[0].address,
        original_terminal_ud2=high-2,capture_callback_call=syscall_proof['entry']['callback_call'],
        fixed_fmask=292608,required_mask=1536,
        no_native_or_callback_IF_enable_before_final_iret=True,
        added_timer_not_reachable_from_syscall=True,
        protected_owner_settled_at_user_boundary_required=True,
        pending_owner_not_observable_by_maskable_IRQ_under_complete_preconditions=True,
        actual_successful_hardware_setup_or_irq_delivery_qualified=False,
        no_nmi_nested_fault_irq_smp_or_migration_claim=True,
        current_task_authority_proved=False,runtime_qualified=False,guest_boots=0)


def prove(executable, physical, prefix_build, timer_build):
    before = {str(path.relative_to(ROOT)):identity(path) for path in sorted(source_paths())}
    policy = load_policy()
    fingerprint = sha(json.dumps(dict(executable=executable,physical=physical,
        prefix=prefix_build,timer=timer_build),sort_keys=True,separators=(',',':')).encode())
    publication = wiring.bind_publication(executable,physical,prefix_build,timer_build)
    require(publication['complete_native_objects'] == 103 and
            publication['all_original_publication_operands_and_success_guards_retained'],
            'new IRQ proof lacks complete actual callback publication binding')
    syscall_proof = syscall.prove(executable,physical,prefix_build,timer_build)
    require(syscall_proof['status'] == 'PASS' and syscall_proof['native_regions'] == 103,
            'new IRQ proof lost the complete 103-object syscall proof')
    s = physical['symbols']
    images,raw_images,rows = image_binding.bind_images(executable,s)
    require(len(rows) == 103 and
            executable['executable_binding']['total_native_object_count'] == 103,
            'new IRQ proof requires the complete actual 103-object inventory')
    spans,names,bound_text = image_binding.bind_native(images,rows,s)
    objects = syscall.bind_original_objects(images,rows,s)
    require([row['object']['path'] for row in objects] ==
            [*map(lambda path:str(Path(path).resolve()),prefix_build['object_paths']),
             str(Path(timer_build['provider']['path']).resolve())],
            'new IRQ proof object ordering differs from original102 plus one')
    require([row['object']['sha256'] for row in objects] ==
            [*prefix_build['object_sha256'],timer_build['provider']['object_sha256']],
            'new IRQ proof raw objects differ from the actual compiler reports')
    roots = syscall.bind_owner_timer_roots(images,physical,syscall_proof['entry'],syscall_proof['callback'])
    require(roots == syscall_proof['timer_physical_binding'] and
            roots['inherited_syscall_roots'] == syscall_proof['tls_physical_binding'],
            'IRQ and syscall complete versioned root observations differ')
    lock = json.loads(old_irq.LOCK.read_bytes())
    require(lock['schema'] == 'heptakernel.hia-irq-user-toolchain-lock.v1' and
            lock['terminal_text_sha256'] == '0ee90f7dc078281f7caf6f4bb96b9dc7f38642fa7f41421eade1690da5dfa583' and
            lock['raw_frame_bytes'] == lock['restored_frame_bytes'] == 160 and
            lock['frame_alignment'] == 16 and lock['callback_offset'] == 16 and
            lock['state_offset'] == 24 and lock['callback_success_status'] == 0,
            'new IRQ proof changed the original interrupt terminal release')
    for key,hash_key in (('overlay','overlay_sha256'),('base_lock','base_lock_sha256'),
                         ('abi','abi_sha256'),('entry_source','entry_source_sha256')):
        require(sha((ROOT/lock[key]).read_bytes()) == lock[hash_key],
                'new IRQ proof changed an original terminal input: '+key)
    entries = [row for row in objects if IRQ_EXPORT in row['exports']]
    callbacks = [row for row in objects if PROVIDER in row['exports']]
    old_callbacks = [row for row in objects if 'native_disk_init_timer_irq' in row['exports']]
    require(len(entries) == len(callbacks) == len(old_callbacks) == 1,
            'new IRQ proof lacks a unique original entry, original timer or new timer')
    entry,callback_object = entries[0],callbacks[0]
    require(set(entry['exports']) == {IRQ_EXPORT} and not entry['relocations'] and
            entry['original_text_sha256'] == entry['loaded_text_sha256'] == lock['terminal_text_sha256'],
            'new IRQ proof did not preserve the complete original interrupt entry')
    require(set(callback_object['exports']) == {PROVIDER} and not callback_object['relocations'] and
            callback_object['object']['sha256'] == timer_build['provider']['object_sha256'],
            'new IRQ proof callback is not its whole closed compiled object')
    require(callback_object['original_text_sha256'] == callback_object['loaded_text_sha256'],
            'new timer callback has changed code bytes')
    require(old_callbacks[0]['object']['path'] in prefix_build['object_paths'],
            'new IRQ proof discarded the original zero-GS timer')
    objdump_name = shutil.which('objdump')
    require(objdump_name is not None,'objdump is required for the new IRQ proof')
    objdump = Path(objdump_name).resolve()
    decoder,interpreter = identity(objdump),identity(Path(sys.executable).resolve())
    section = images[0]['sections']['.text']
    start,end = s['syscall_callback'],section['address']+section['size']
    instructions = stack.decode(image_binding.section_bytes(images[0],start,end-start),start,objdump)
    analyzer = stack.Analyzer(instructions,spans,s,-1,262144-184)
    callback = analyzer.function(s[PROVIDER])
    require(callback['return_sites'] > 0 and not analyzer.handoff_sites,
            'new timer callback lacks its ordinary full-status return')
    reached,pending = set(),[s[PROVIDER]]
    while pending:
        address = pending.pop()
        if address in reached:
            continue
        require(callback_object['text_base'] <= address <
                callback_object['text_base']+callback_object['text_bytes'],
                'new timer callback leaves its one original compiled object')
        reached.add(address)
        function = analyzer.functions.get((address,'native'))
        require(function is not None,'new timer private callee has no actual native stack bound')
        pending.extend(row['target'] for row in function['calls'])
    require(set(analyzer.functions) == {(address,'native') for address in reached},
            'new timer call graph includes an unclassified entry')
    for address in analyzer.decoded_reachable:
        row = instructions[address]
        require(row.operation not in FORBIDDEN_IF_PATH | {'wrmsr','swapgs'},
                'new timer reachable native code changes interrupt or MSR/GS domains')
        if row.operation in ('mov','movabs'):
            require(row.operands.split(',',1)[0] not in ('fs','gs','ss','cs','ds','es'),
                    'new timer reachable native code writes a segment selector')
    adapter = wiring.bind_adapter(images,s)
    call = instructions.get(adapter['call']['address'])
    require(call is not None and call.raw[0:1] == b'\xe8' and len(call.raw) == 5 and
            stack.direct_target(call) == s[PROVIDER] and
            call.following == adapter['call']['return_site'],
            'new timer adapter direct call target is not an actual instruction')
    require(adapter['callee_bound_must_be_added_to_adapter_debt'] == 16 and
            adapter['incoming_return_bytes'] == 8 and adapter['alignment_bytes'] == 8 and
            adapter['native_return_bytes'] == 8,
            'new timer adapter omitted actual stack debt')
    adapter_bound = dict(bytes=16+callback['bytes'])
    terminal = terminal_bound(instructions,s[IRQ_EXPORT],
        entry['text_base']+entry['text_bytes'],adapter_bound,s)
    maximum = terminal['terminal_maximum_stack_bytes']
    require(maximum == max(168,184+callback['bytes']) and
            terminal['call']['target'] == s[wiring.ADAPTER],
            'new timer IRQ terminal or adapter peak accounting changed')
    required = 3*maximum+4096
    require(required <= 262144,'new timer IRQ stack lacks the unchanged transitive-bound margin')
    exclusion = if_closed_graph(instructions,spans,s,syscall_proof,objects,callback_object)
    require(identity(objdump) == decoder and identity(Path(sys.executable).resolve()) == interpreter,
            'new IRQ proof decoder or interpreter changed')
    require({str(path.relative_to(ROOT)) for path in source_paths()} == set(before),
            'new IRQ proof source inventory changed')
    for name,row in before.items():
        require(identity(ROOT/name) == row,'new IRQ proof source changed during readback')
    for row in objects:
        require(identity(row['object']['path']) == row['object'],'new IRQ proof raw object changed')
    for key,raw in zip(('linked','image'),raw_images,strict=True):
        require(Path(executable[key]['path']).read_bytes() == raw,'new IRQ proof image changed')
    require(wiring.compose_native_binding(prefix_build,timer_build,
        executable['linked']['path'],executable['image']['path']) == executable['executable_binding'],
        'new IRQ proof final whole-image binding changed')
    require(sha(json.dumps(dict(executable=executable,physical=physical,
        prefix=prefix_build,timer=timer_build),sort_keys=True,separators=(',',':')).encode()) == fingerprint,
        'new IRQ proof input reports changed')
    return dict(schema=SCHEMA,status='PASS',kind=wiring.KIND,
        proof_kind='complete static IRQ stack, original publication and conditional syscall IF exclusion',
        native_regions=103,preserved_native_objects=102,added_raw_kernel_objects=1,
        configured_stack_bytes=262144,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        maximum_stack_bytes=maximum,required_stack_bytes=required,
        component_bounds=dict(capture_and_flags=168,callback_call=184+callback['bytes']),
        provider_transitive_bound_bytes=callback['bytes'],adapter_transitive_bound_bytes=16+callback['bytes'],
        hardware_stack_bytes=40,saved_gpr_bytes=120,captured_frame_bytes=160,
        terminal_call_return_bytes=8,adapter_alignment_bytes=8,provider_call_return_bytes=8,
        irq_stack_address=s['irq_stack'],irq_top_address=s['irq_top'],
        raw_frame_address=s['irq_top']-160,terminal=terminal,adapter=adapter,
        original_entry_object=entry,original_zero_GS_timer_object=old_callbacks[0],
        new_timer_whole_object=callback_object,provider_reachable_functions=sorted(reached),
        native_functions=[dict(row,name=names.get(address,'function@'+hex(address)))
            for (address,mode),row in sorted(analyzer.functions.items())],
        native_synchronous_trap_sites=sorted(analyzer.trap_sites),
        complete_raw_object_binding=objects,complete_native_text_binding=bound_text,
        complete_loaded_text_sha256=sha(section['data']),
        actual_PT_LOAD_and_both_images_bound=True,all_original_objects_reread=True,
        physical_binding=roots,callback_publication_binding=publication,
        conditional_syscall_IF_exclusion=exclusion,
        complete_syscall_stack_proof=syscall_proof,
        complete_syscall_proof_observes_same_103_image_files=True,
        complete_syscall_native_inventory_claim_is_exactly_103=True,
        original_boot_and_fault_and_complete_syscall_stack_gates_separately_required=True,
        native_mixed_gate_receipt_separately_required=True,native_mixed_gate_qualified=False,
        canonical_stack_checker_unchanged=True,independent_typed_syscall_checker_unchanged=True,
        old_module_mutated_or_monkeypatched=False,all_irq_native_calls_analyzed=True,
        original_indirect_IRQ_callback_count=1,new_direct_adapter_call_count=1,
        unresolved_indirect_native_calls=0,recursive_calls=0,unknown_stack_mutations=0,
        no_stack_handoff=True,original_same_frame_IRETQ_bound=True,
        owner_bound_nonzero_GS_source_and_native_bytes_preserved=True,
        actual_live_descriptor_or_owner_observed=False,
        actual_successful_hardware_initialization_qualified=False,
        actual_interrupt_delivery_qualified=False,current_task_authority_proved=False,
        arbitrary_user_segment_or_FSGSBASE_qualified=False,
        nonzero_SET_GS_timer_runtime_qualified=False,default158_qualified=False,
        runtime_qualified=False,guest_boots=0,provider_calls=0,privileged_host_executions=0,
        changed_image_executions=0,full_linux_acceptance='HOLD',
        synchronous_guard_UD2_is_a_precondition_violation=True,
        no_nmi_nested_irq_fault_smp_or_migration_qualification=True,
        required_external_preconditions=policy['required_external_preconditions'],
        images={key:executable[key] for key in ('linked','image')},
        decoder=decoder,interpreter=interpreter,source_inputs=before,
        checker=before[str(Path(__file__).resolve().relative_to(ROOT))],
        policy=before[str(POLICY.relative_to(ROOT))],all_inputs_reread=True)
