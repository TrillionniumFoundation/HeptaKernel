#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prove the HIA controls capture on the unchanged first-entry IST1 budget.

This additive checker preserves the original checker and every predecessor
author hash. Its caller adds a returned native helper before the original
publisher. The original policy, ELF/physical/native binding functions and
machine-code Analyzer remain unchanged. A complete verified runtime is a
prerequisite; this additional static proof executes no guest or privileged code.
"""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Fault-controls stack verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import check_disk_init_boot_stack as boot_stack
import check_disk_init_fault_stack as original

ProofError, require = original.ProofError, original.require
sha, identity, elf = original.sha, original.identity, original.elf
POLICY = original.POLICY
GPRS, INITIAL_BYTES, CONTROL_BYTES = original.GPRS, original.INITIAL_BYTES, original.CONTROL_BYTES
PUBLISH_EXPORT, PUBLISH_LABELS = original.PUBLISH_EXPORT, original.PUBLISH_LABELS
CAPTURE_KINDS = (*original.CAPTURE_KINDS, 'hia-fault-controls-v1')
COMBINED_KIND = 'hia-fault-capture-v1'
SHARED_KIND = 'hia-nested-fault-stop-v1'
CONTROLS_EXPORT = 'native_disk_init_fault_controls'
CONTROLS_LABELS = ('fault_controls_arguments_site', 'fault_controls_call_site',
                   'fault_controls_call_return', 'fault_controls_refused')
ORIGINAL_CHECKER_SHA256 = '6e6f45c1cf3c1a643f0299e9a17e887c2d5b4b36b33c1ef58a29d72e1ce7952c'
load_policy, section_bytes = original.load_policy, original.section_bytes
bind_images, bind_physical = original.bind_images, original.bind_physical
bind_stubs, bind_native = original.bind_stubs, original.bind_native
fatal_prefix, native_fatal_prefix = original.fatal_prefix, original.native_fatal_prefix


def source_paths(*, combined=False, shared=False):
    extra = set()
    if combined:
        import disk_init_fault_capture as capture
        extra = capture.source_paths()
    if shared:
        import disk_init_fault_stop as nested
        extra.update(nested.source_paths())
    return extra | original.source_paths() | {
        Path(__file__).resolve(), ROOT / 'src/disk_init_fault_controls.hepta',
        ROOT / 'arch/x86_64/disk_init_fault_controls_candidate_boot.S',
        ROOT / 'compatibility/disk-init-fault-controls-source-candidate-v1.json',
        ROOT / 'tests/test_disk_init_fault_controls_stack.py'}


def bind_symbols(images, physical, capture_kind):
    if capture_kind == SHARED_KIND:
        import disk_init_fault_stop as nested
        symbols = physical['symbols']
        if nested.contract.terminal_transfer(symbols):
            import disk_init_stop_transfer as transfer
            for image in images:
                nested.bind(image, symbols)
            return transfer.bind_symbols(images, physical)
        bound = original.bind_symbols(images, physical, original.CAPTURE_KINDS[1])
        for image in images:
            nested.bind(image, symbols)
        extra = (nested.contract.SYMBOL, nested.capture.SYMBOL, *nested.LABELS)
        bound.update({name: symbols[name] for name in extra})
        return bound
    if capture_kind == COMBINED_KIND:
        import disk_init_fault_capture as capture
        bound = original.bind_symbols(images, physical, original.CAPTURE_KINDS[1])
        symbols = physical['symbols']
        for image in images:
            capture.bind(image, symbols)
        bound.update({name: symbols[name] for name in (capture.SYMBOL, *capture.LABELS)})
        return bound
    require(capture_kind == CAPTURE_KINDS[2], 'controls symbol binding requires HIA controls capture')
    bound = original.bind_symbols(images, physical, original.CAPTURE_KINDS[1])
    symbols = physical['symbols']
    names = {*CONTROLS_LABELS, CONTROLS_EXPORT}
    require(names <= set(symbols), 'missing HIA controls symbol in physical binding')
    for image in images:
        require(names <= set(image['symbols']), 'missing HIA controls symbol in linked image')
        require(all(image['symbols'][name]['value'] == symbols[name] for name in names),
                'HIA controls symbol differs from linked image')
        text_index = image['sections']['.text']['index']
        require(all(image['symbols'][name]['section'] == text_index for name in names),
                'HIA controls code symbol is outside loaded text')
    bound.update({name: symbols[name] for name in names})
    return dict(sorted(bound.items()))


def controls_fatal_prefix(symbols):
    """Bind the HIA control capture and both complete caller return paths.

    Successful capture continues to the original six-word publisher. Refusal
    restores the same 32-byte prefix and branches directly to the original
    fatal status envelope with the full nonzero RAX untouched. The helper and
    publisher frames have returned before that envelope starts.
    """
    base = symbols['fatal_trap']
    code, parts = bytearray(), {}
    def emit(name, raw, **extra):
        require(name not in parts, 'duplicate controls fatal-prefix part')
        parts[name] = dict(address=base + len(code), bytes=len(raw), hex=bytes(raw).hex(), **extra)
        code.extend(raw)
    def relative(name, opcode, target, *, short=False):
        width = 1 if short else 4
        following = base + len(code) + len(opcode) + width
        displacement = target - following
        require(-(1 << (width * 8 - 1)) <= displacement < 1 << (width * 8 - 1),
                'HIA controls fault target out of range')
        emit(name, opcode + struct.pack('<b' if short else '<i', displacement), target=target)
    for register in GPRS:
        index = boot_stack.REG64.index(register)
        emit('push_' + register, (b'\x41' if index >= 8 else b'') + bytes([0x50 + index % 8]))
    emit('clear_direction', b'\xfc')
    require(base + len(code) == symbols['fault_controls_arguments_site'],
            'HIA controls argument label changed')
    emit('reserve_controls', bytes.fromhex('48 83 ec 20'))
    emit('controls_source', bytes.fromhex('48 89 e7'))
    relative('fault_stack_argument', bytes.fromhex('48 8d 35'), symbols['fault_stack'])
    relative('fault_top_argument', bytes.fromhex('48 8d 15'), symbols['fault_top'])
    require(base + len(code) == symbols['fault_controls_call_site'],
            'HIA controls call label changed')
    relative('controls_call', b'\xe8', symbols[CONTROLS_EXPORT])
    require(base + len(code) == symbols['fault_controls_call_return'],
            'HIA controls call-return label changed')
    emit('capture_success_condition', bytes.fromhex('48 85 c0'))
    relative('capture_success_branch', b'\x74', symbols['fault_publish_arguments_site'], short=True)
    require(base + len(code) == symbols['fault_controls_refused'],
            'HIA controls refusal label changed')
    emit('restore_refused_controls', bytes.fromhex('48 83 c4 20'))
    relative('refuse_to_stop', b'\xeb', symbols['fatal_status'], short=True)
    require(base + len(code) == symbols['fault_publish_arguments_site'],
            'HIA controls publisher argument label changed')
    emit('capture_source', bytes.fromhex('48 89 e7'))
    emit('capture_bytes', b'\xbe' + struct.pack('<I', 208))
    relative('record_destination', bytes.fromhex('48 8d 15'), symbols['fault_record'])
    emit('record_bytes', b'\xb9' + struct.pack('<I', 256))
    relative('runtime_destination', bytes.fromhex('4c 8d 05'), symbols['exec_fetch_context'])
    emit('runtime_bytes', b'\x41\xb9' + struct.pack('<I', 512))
    require(base + len(code) == symbols['fault_publish_call_site'],
            'HIA controls publisher call label changed')
    relative('publisher_call', b'\xe8', symbols[PUBLISH_EXPORT])
    require(base + len(code) == symbols['fault_publish_call_return'],
            'HIA controls publisher call-return label changed')
    emit('restore_controls', bytes.fromhex('48 83 c4 20'))
    require(base + len(code) == symbols['fault_publish_restore_return'] == symbols['fatal_status'],
            'HIA controls publisher restore does not fall through exactly to fatal_status')
    require(len(code) == 103, 'unexpected independently constructed HIA controls fatal-prefix size')
    return dict(site=base, end=base + len(code), bytes=len(code), hex=bytes(code).hex(),
        sha256=sha(bytes(code)), parts=parts, stack_bytes=120 + CONTROL_BYTES,
        temporary_control_bytes=CONTROL_BYTES, capture_bytes=208, machine_argument_words=6,
        controls_machine_argument_words=3,
        capture_offsets=dict(cr2=0, cr3=8, cr0=16, cr4=24, frame=32),
        record_bytes_written=208, snapshot_bytes=176, full_u64_diagnostic_preserved=True,
        assembly_fault_control_reads=False, assembly_fault_state_publications=False,
        full_u64_capture_result_tested=True, refusal_skips_publisher=True,
        refusal_status_word_preserved=True, both_paths_release_control_prefix=True,
        restored_stack_bytes=INITIAL_BYTES)


def bind_capture_prefix(images, symbols, capture_kind):
    """Bind the exact selected caller, terminal and labels in both loaded images."""
    require(capture_kind in (*CAPTURE_KINDS, COMBINED_KIND, SHARED_KIND), 'unsupported fault capture selection')
    require(len(images) == 2, 'fault prefix requires both loaded images')
    if capture_kind == SHARED_KIND:
        import disk_init_fault_stop as nested
        prefix = nested.prefix(symbols)
    elif capture_kind == COMBINED_KIND:
        import disk_init_fault_capture as capture
        prefix = capture.prefix(symbols)
    else:
        prefix = {CAPTURE_KINDS[0]: fatal_prefix, CAPTURE_KINDS[1]: native_fatal_prefix,
                  CAPTURE_KINDS[2]: controls_fatal_prefix}[capture_kind](symbols)
    for image in images:
        require(section_bytes(image, prefix['site'], prefix['bytes']) == bytes.fromhex(prefix['hex']),
                'fatal capture prefix byte binding failed')
        if capture_kind == SHARED_KIND and nested.contract.gated(symbols):
            require(section_bytes(image, symbols[nested.contract.SYMBOL] + 9, 2) == b'\xfa\xfc',
                    'IST1 does not disable interrupts and clear direction')
        else:
            require(section_bytes(image, symbols['fatal_status'], 1) == b'\xfa',
                    'fatal_status does not begin with CLI')
        if 'stop_transfer_site' in symbols or 'trap_direct_end' in symbols:
            import disk_init_stop_transfer as transfer
            require(capture_kind == SHARED_KIND, 'terminal stop needs shared fault capture')
            transfer.bind(image, symbols)
        else:
            require(section_bytes(image, symbols['halt_forever'], 4) == bytes.fromhex('fa f4 eb fc'),
                    'fault fail-stop terminal changed')
    return prefix


def prove(executable, physical_binding, *, expected_capture_kind=CAPTURE_KINDS[2], stopvector=False):
    """Low-level static proof; first verify the original baseline runtime.

    Negative controls call this layer with copied images and fresh image/native
    hashes. They never bypass baseline verification or execute a changed image.
    """
    shared = expected_capture_kind == SHARED_KIND
    combined = shared or expected_capture_kind == COMBINED_KIND
    retained = INITIAL_BYTES + (CONTROL_BYTES if shared else 0)
    source_before = {str(path.resolve()): identity(path)
                     for path in sorted(source_paths(combined=combined, shared=shared))}
    policy = load_policy()
    require(combined or expected_capture_kind == CAPTURE_KINDS[2], 'controls proof requires HIA controls capture')
    require(identity(Path(original.__file__).resolve())['sha256'] == ORIGINAL_CHECKER_SHA256,
            'original fault-stack checker identity changed')
    symbols = physical_binding['symbols']
    import faultcall_contract as stop_contract
    gate = stop_contract.gated(symbols)
    direct = stop_contract.direct(symbols)
    require(type(stopvector) is bool and stopvector == (gate or 'stopvector_site' in symbols) and
            (not stopvector or (shared and retained == 208 and symbols['fault_top'] % 16 == 0)),
            'stop vector fault stack differs')
    required_symbols = {'_start', '__kernel_start', '__kernel_end', 'fatal_trap', 'fatal_status',
                        'halt_forever', 'fault_stack', 'fault_top'}
    halt = stop_contract.terminal_transfer(symbols)
    if halt:
        import disk_init_stop_transfer as transfer
        require(stopvector and shared, 'stop transfer requires nested fault capture')
        required_symbols.remove('halt_forever')
        if direct:
            required_symbols.remove('fatal_trap')
            required_symbols.update((stop_contract.DIRECT_END, stop_contract.SYMBOL, 'trap_stubs_start'))
        else:
            required_symbols.update(('stop_transfer_site', 'stop_transfer_end'))
    if gate:
        required_symbols.remove('fatal_status')
    require(required_symbols <= set(symbols), 'missing fault proof entry symbols')
    input_digest = sha(json.dumps(dict(executable=executable, physical=physical_binding),
                                 sort_keys=True, separators=(',', ':')).encode())
    images, raw_images, native_rows = bind_images(executable, symbols)
    symbol_binding = bind_symbols(images, physical_binding, expected_capture_kind)
    physical = bind_physical(images, physical_binding)
    stub_checker = bind_stubs
    if direct:
        import disk_init_trap_direct as vectors
        stub_checker = vectors.bind_stubs
    stubs = stub_checker(images[0], symbols)
    require(stub_checker(images[1], symbols) == stubs, 'fault stubs differ between images')
    prefix = bind_capture_prefix(images, symbols, expected_capture_kind)
    binder = transfer.bind_native if halt else bind_native
    spans, names, bound_native = binder(images, native_rows, symbols)
    objdump_name = shutil.which('objdump')
    require(objdump_name is not None, 'objdump unavailable')
    objdump = Path(objdump_name).resolve()
    decoder_before = identity(objdump)
    python_before = identity(Path(sys.executable).resolve())
    start = symbols[stop_contract.SYMBOL if direct else 'fatal_trap' if gate else 'fatal_status']
    # The native export lies after its private body. Start decoding
    # at the first native object, including all possible callees.
    first = min(base for base, _ in spans) if direct else start
    section = images[0]['sections']['.text']
    suffix = section_bytes(images[0], first, section['address'] + section['size'] - first)
    instructions = boot_stack.decode(suffix, first, objdump)
    analyzer = boot_stack.Analyzer(instructions, spans, symbols, -1, 16384 - retained, fault_gate=gate)
    root = analyzer.function(start, 'native' if direct else 'boot')
    require(not analyzer.handoff_sites, 'fault path reaches an external stack handoff')
    require(root['return_sites'] == 0, 'fault path returns to the interrupted context')
    if direct:
        require(len(stubs) == 256 and all(row['target'] == start and row['normalized_entry_bytes'] == 56
                for row in stubs) and not root['calls'], 'direct fault entry changed')
        vector_sites = [row['jump_address'] for row in stubs]
    elif halt:
        require(not root['calls'], 'unexpected call on stop transfer')
        call = transfer.edge(root, symbols)
    else:
        require(len(root['calls']) == 1 and root['calls'][0]['address'] == symbols['stop_report_call_site'] and
                root['calls'][0]['caller_debt'] == (0 if stopvector else 16), 'fault stop envelope has an unexpected direct call')
        call = root['calls'][0]
        require(instructions[call['address']].following == symbols['stop_report_call_return'],
                'fault stop call-return label changed')
    direct_name = names.get(start if direct else call['target'])
    require(direct_name in ('native_disk_init_stop_report', 'native_disk_init_stop_start'),
            'fault stop envelope calls an unqualified coordinator')
    fatal_path_kind = ('original-direct-stop-report-v1' if direct_name == 'native_disk_init_stop_report'
                       else 'hia-stop-start-v1')
    # For the shared entry, the branch skips only CLI and the tag reset
    # in fatal_status. Both instructions have zero stack effect. The complete
    # 208-byte frame remains live throughout both nested calls. Legacy callers
    # release their 32 control bytes before entering the stop envelope.
    publisher, capture_call, controls, controls_call = None, None, None, None
    publication_maximum = controls_maximum = INITIAL_BYTES
    publish_export = PUBLISH_EXPORT
    if combined:
        import disk_init_fault_capture as capture
        publish_export = capture.SYMBOL
        matches = [row for row in native_rows if publish_export in row['exports']]
        require(len(matches) == 1 and matches[0]['object_sha256'] == capture.OBJECT and
                sha(capture.source()) == capture.SOURCE_SHA, 'fault capture binding changed')
        capture.bind_object(images, symbols, Path(matches[0]['path']).read_bytes())
    if combined or expected_capture_kind in CAPTURE_KINDS[1:]:
        require(names.get(symbols[publish_export]) == publish_export,
                'selected native fault publisher missing from complete inventory')
        publisher = analyzer.function(symbols[publish_export], 'native')
        require(publisher['return_sites'] > 0 and not analyzer.handoff_sites,
                'native fault publisher does not return through the bound caller')
        require((INITIAL_BYTES + CONTROL_BYTES) % 16 == 0,
                'native fault publisher call is unaligned')
        publication_maximum = INITIAL_BYTES + CONTROL_BYTES + 8 + publisher['bytes']
        if not shared:
            capture_call = dict(address=symbols['fault_publish_call_site'],
                target=symbols[publish_export], target_name=publish_export,
                return_address=symbols['fault_publish_call_return'],
                caller_debt=INITIAL_BYTES + CONTROL_BYTES,
                return_address_bytes=8, native_transitive_bound_bytes=publisher['bytes'],
                maximum_stack_bytes=publication_maximum,
                restored_fatal_entry_bytes=INITIAL_BYTES)
    if shared:
        import disk_init_fault_stop as nested
        require(direct_name == nested.contract.SYMBOL, 'wrong shared stop entry')
        matches = [row for row in native_rows if direct_name in row['exports']]
        reports = [row for row in native_rows if nested.stop.REPORTER in row['exports']]
        obj = nested.contract.owner_sha(symbols) if halt else nested.contract.VECTOR_OBJECT if stopvector else nested.contract.OBJECT
        src = nested.owner.GATE_SHA if gate else nested.owner.HALT_SHA if halt else nested.owner.VECTOR_SHA if stopvector else nested.owner.SOURCE_SHA
        require(len(matches) == len(reports) == 1 and reports[0]['object_sha256'] == nested.stop.PROVIDER and
                matches[0]['object_sha256'] == obj and
                sha(nested.owner.source(stopvector, halt=halt, gate=gate)) == src, 'shared stop inputs differ')
        returns = nested.contract.bind_images(images, symbols, Path(matches[0]['path']).read_bytes())
        debt = nested.bind_stack(analyzer, symbols, *returns)
        before = retained + (0 if direct else call['caller_debt']) + debt
        publication_maximum = before + 8 + publisher['bytes']
        require(publication_maximum <= retained + root['bytes'], 'shared stop omitted nested publisher')
        capture_call = dict(address=returns[0] - 5, target=symbols[publish_export], target_name=publish_export,
            return_address=returns[0], caller_debt=before, return_address_bytes=8,
            native_transitive_bound_bytes=publisher['bytes'], maximum_stack_bytes=publication_maximum,
            restored_caller_bytes=before, retained_frame_bytes=retained)
        fatal_path_kind = 'hia-terminal-fault-stop-v1' if halt else 'hia-shared-fault-stop-v1'
        if gate:
            entry = analyzer.gate_proof
            require(entry and entry['fault'] and entry['normalized_bytes'] == 56 and
                    entry['additional_bytes'] == prefix['native_stack_bytes'] == 152 and
                    entry['fault_stack_bytes'] == retained == entry['normalized_bytes'] + entry['additional_bytes'] and
                    prefix['stack_bytes'] == 0 and prefix['end'] == (entry['common'] if direct else symbols['stop_transfer_end']),
                    'native IST1 stack accounting differs')
            fatal_path_kind = 'hia-direct-ist1-stop-v1' if direct else 'hia-ist1-stop-v1'
    if expected_capture_kind == CAPTURE_KINDS[2]:
        require(names.get(symbols[CONTROLS_EXPORT]) == CONTROLS_EXPORT,
                'native fault controls helper missing from complete inventory')
        controls = analyzer.function(symbols[CONTROLS_EXPORT], 'native')
        require(controls['return_sites'] > 0 and not analyzer.handoff_sites,
                'native fault controls helper does not return through the bound caller')
        require((INITIAL_BYTES + CONTROL_BYTES) % 16 == 0,
                'native fault controls call is unaligned')
        controls_maximum = INITIAL_BYTES + CONTROL_BYTES + 8 + controls['bytes']
        controls_call = dict(address=symbols['fault_controls_call_site'],
            target=symbols[CONTROLS_EXPORT], target_name=CONTROLS_EXPORT,
            return_address=symbols['fault_controls_call_return'],
            caller_debt=INITIAL_BYTES + CONTROL_BYTES,
            return_address_bytes=8, native_transitive_bound_bytes=controls['bytes'],
            maximum_stack_bytes=controls_maximum, success_reaches_publisher=True,
            refusal_skips_publisher=True, restored_fatal_entry_bytes=INITIAL_BYTES)
    reachable_exports = {names[address] for address, mode in analyzer.functions
                         if mode == 'native' and address in names}
    require('native_disk_init_stop_report' in reachable_exports,
            'fault path does not reach the preserved original stop reporter')
    terminal = nested.contract.terminal(symbols) if halt else symbols['halt_forever']
    require({terminal, terminal + 1, terminal + 2} <= analyzer.decoded_reachable,
            'fault path does not retain the exact unconditional halt loop')
    maximum = max(retained + root['bytes'], publication_maximum, controls_maximum)
    required = maximum * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes']
    require(required <= 16384, 'fault stack lacks required transitive-bound margin')
    require(identity(objdump) == decoder_before and identity(Path(sys.executable).resolve()) == python_before,
            'fault proof decoder or interpreter identity changed')
    require({str(path.resolve()) for path in
             source_paths(combined=combined, shared=shared)} == set(source_before),
            'fault proof source inventory changed')
    for source_path, receipt in source_before.items():
        require(identity(Path(source_path)) == receipt, 'fault checker/source/policy changed during proof')
    for key, original_image in zip(('linked', 'image'), raw_images):
        require(Path(executable[key]['path']).read_bytes() == original_image, 'fault image changed during proof')
    require(sha(json.dumps(dict(executable=executable, physical=physical_binding),
                           sort_keys=True, separators=(',', ':')).encode()) == input_digest,
            'fault in-memory image or physical receipt changed')
    functions = [{**row, 'name': names.get(address, ('fatal_trap' if gate else 'fatal_status') if address == start else 'function@' + hex(address))}
                 for (address, mode), row in sorted(analyzer.functions.items())]
    longest_chain = root['chain']
    if publisher is not None and publication_maximum > retained + root['bytes']:
        longest_chain = publisher['chain']
    if controls is not None and controls_maximum > max(retained + root['bytes'], publication_maximum):
        longest_chain = controls['chain']
    return dict(schema='heptakernel.disk-init-fault-controls-stack-proof.v1', status='PASS',
        scope=policy['scope'], baseline_runtime_verification_required=True,
        fatal_path_kind=fatal_path_kind,
        **({'ist1': analyzer.gate_proof} if gate else {}),
        **({'fatal_root_vectors': dict(sites=vector_sites, target=start, target_name=direct_name,
                                        caller_debt=0, return_address_bytes=0), 'native_halt': terminal} if direct
           else {'fatal_root_transfer': dict(call, target_name=direct_name), 'native_halt': terminal} if halt
           else {'fatal_root_call': dict(call, target_name=direct_name)}),
        capture_path_kind=expected_capture_kind, native_capture_call=capture_call,
        publisher_transitive_bound_bytes=publisher['bytes'] if publisher is not None else 0,
        native_controls_call=controls_call,
        controls_transitive_bound_bytes=controls['bytes'] if controls is not None else 0,
        controls_maximum_stack_bytes=controls_maximum,
        controls_publication_and_stop_frames_live_sequentially=not shared,
        publication_maximum_stack_bytes=publication_maximum,
        publication_and_stop_frames_live_sequentially=not shared,
        original_stop_report_reachable=True,
        runtime_qualified=False, full_linux_acceptance='HOLD', qemu_boots=0,
        guest_executions=0, privileged_host_executions=0, changed_image_executions=0,
        configured_stack_bytes=16384, evaluated_stack_bytes=16384,
        fault_stack_address=symbols['fault_stack'], fault_top_address=symbols['fault_top'],
        initial_stack_bytes=56 if gate else retained,
        fatal_transitive_bound_bytes=root['bytes'] + (prefix['native_stack_bytes'] if gate else 0),
        maximum_stack_bytes=maximum, required_stack_bytes=required,
        unused_stack_bytes=16384 - maximum, minimum_capacity_multiple=3,
        additional_reserve_bytes=4096, fatal_entry_rsp_modulo_16=8 if gate else 0,
        hardware_frame_bytes=40, normalized_stub_frame_bytes=56, saved_gpr_bytes=120,
        stubs=stubs, fatal_prefix=prefix, bound_stub_count=256,
        physical_binding=physical, relevant_symbol_binding=symbol_binding,
        native_regions=len(spans), complete_native_text_binding=bound_native,
        native_rows_equal_in_both_images=True, actual_PT_LOAD_bytes_bound=True,
        complete_loaded_text_sha256=sha(section['data']),
        functions=functions, reachable_functions=len(functions),
        reachable_instructions=len(analyzer.decoded_reachable),
        longest_path=[names.get(address, ('fatal_trap' if gate else 'fatal_status') if address == start else 'function@' + hex(address))
                      for address in longest_chain],
        synchronous_trap_sites=sorted(analyzer.trap_sites),
        further_exception_is_precondition_violation=True, handoff_sites=[],
        indirect_calls=0, recursive_calls=0, unknown_instructions=0,
        unknown_stack_mutations=0, inconsistent_stack_merges=0,
        all_reachable_direct_calls_analyzed=True, return_addresses_included=True,
        frame_spills_and_manual_alignment_included=True, original_halt_bound=not halt,
        nested_fault_recovery_qualified=False, nmi_or_machine_check_qualified=False,
        irq_stack_qualified=False, preactivation_entry_qualified=False,
        preconditions=policy['preconditions'], limitations=policy['limitations'],
        images={key: executable[key] for key in ('linked', 'image')},
        decoder=decoder_before, interpreter=python_before, source_inputs=source_before,
        source_identity_format='absolute-path-v1',
        source_roots=dict(candidate=str(ROOT), baseline=str(original.ROOT)),
        checker=source_before[str(Path(__file__).resolve())],
        policy=source_before[str(POLICY.resolve())], all_inputs_reread=True)

