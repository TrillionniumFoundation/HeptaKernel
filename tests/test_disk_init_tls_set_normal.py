#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe the sealed original TLS coordinator graph in normal PC/Q35 guests."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS coordinator hardware qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_tls_set_build_support as native
import test_x86_tls_set_commit_normal as harness
from virtio_blk_legacy_support import elf, section_bytes_at

BOOT = ROOT / 'tests/fixtures/disk_init_tls_set_normal.S'
LINKER = ROOT / 'tests/fixtures/disk_init_tls_set_normal.ld'
DOC = ROOT / 'docs/native-disk-init-tls-set-normal.md'
SCHEMA = 'heptakernel.disk-init-tls-set-normal.v1'
ROLES = ('coordinator', 'owner', 'planner', 'snapshot', 'set')
MACHINES = ('pc', 'q35')
MASK, LIMIT = (1 << 64) - 1, 0x7ffffffff000
SET_FS, SET_GS, GET_FS, GET_GS = 4098, 4097, 4099, 4100
CONFIGS, STEPS, CONFIG_BYTES = 4, 24, 64
HEADER_BYTES, ROW_BYTES = 104, 2528
ROOT_BYTES, BACKING_BYTES, GUARD_BYTES, ALLOCATION_BYTES = 1024, 1056, 32, 1120
SENTINEL = 0x12579bdf2468ace0
sha, identity = native.sha, native.identity
SCOPE = dict(host_subject_calls=0, host_privileged_calls=0,
    deliberate_fault_probes=0, invalid_memory_probes=0, subject_loaded_in_host=False,
    instruction_bytes_rewritten=False, default_syscall_158_integrated=False,
    physical_task_authentication=False, migration_or_async_exclusion_proved=False,
    interrupt_or_nested_entry_qualified=False, failed_owner_recovery_qualified=False,
    atomic_multiword_publication_qualified=False, production_hardware_qualified=False,
    direct_terminal_instruction_count_observed=False, full_linux_set_semantics=False,
    runtime_qualified=False, full_linux_acceptance='HOLD')


def checked_bytes(row):
    assert identity(row['path']) == row
    return Path(row['path']).read_bytes()


def write_json(path, value):
    native.owner.planner.write_json(path, value)


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(value & MASK for value in values))


def read_words(raw, at, count):
    return list(struct.unpack_from('<' + 'Q' * count, raw, at))


def put(raw, at, *values):
    raw[at:at + 8 * len(values)] = words(*values)


def configurations(symbols):
    fs, gs, kernel = (symbols[name] for name in ('fs_arena', 'user_gs_arena', 'kernel_gs_arena'))
    return ((0, gs + 16, kernel, 0, 0, fs + 64, gs + 96, 0),
            (fs + 32, gs + 48, kernel + 64, 16, 0, fs + 128, gs + 256, 0),
            (fs + 256, gs + 384, kernel + 128, 0, 16, 0, gs + 512, 0),
            (fs + 1024, gs + 1536, kernel + 192, 16, 16, fs + 2048, 0, 0))


def header_words(subject_bytes):
    return (1, CONFIGS * STEPS, ROW_BYTES, CONFIGS, STEPS, ALLOCATION_BYTES,
            BACKING_BYTES, GUARD_BYTES, ROOT_BYTES, subject_bytes, CONFIG_BYTES, 1)


def initial_allocation(config, index):
    raw = bytearray((0x29 + index + 29 * i) & 255 for i in range(ALLOCATION_BYTES))
    root = memoryview(raw)[GUARD_BYTES:GUARD_BYTES + ROOT_BYTES]
    root[272:592] = bytes(320)
    root[:64] = words(1, 0x100000001 + index, 0x200000003 + index, index,
                      0x300000005 + index, 0, config[2], 0)
    return bytes(raw)


def prepare(previous, config, sequence):
    """Independent fixture input model, including private refusal variants."""
    assert 0 <= sequence < STEPS
    allocation = bytearray(previous)
    root = bytearray(allocation[GUARD_BYTES:GUARD_BYTES + ROOT_BYTES])
    operation = 0 if sequence in (0, 15, 18) else 1
    length = {16: 1023, 17: 1025, 18: 0}.get(sequence, ROOT_BYTES)
    is_gs = sequence in (2, 4, 9, 13, 20, 23)
    option, desired = (SET_GS, config[6]) if is_gs else (SET_FS, config[5])
    if sequence == 4: option |= 0x1234567800000000
    elif sequence == 5: option = GET_FS
    elif sequence == 6: option = 30583
    elif sequence == 7: desired = LIMIT
    elif sequence in (8, 9, 10, 11):
        at = {8: 8, 9: 40, 10: 48, 11: 336}[sequence]
        put(root, at, read_words(root, at, 1)[0] ^ 1)
    elif sequence in (12, 13):
        put(root, 280, 1 if sequence == 12 else 3)
        put(root, 576, -115 if sequence == 12 else -5)
    elif sequence == 14:
        put(root, 40, MASK)
        put(root, 320, MASK)
    elif sequence == 15: put(root, 40, 0)
    elif sequence in (19, 20): desired = 0
    elif sequence == 21: option |= 1 << 63
    put(root, 64, option, desired)
    allocation[GUARD_BYTES:GUARD_BYTES + ROOT_BYTES] = root
    return bytes(allocation), (operation, length, option, desired)


def canonical_plan(option, value, snapshot):
    dispatch = option & 0xffffffff
    action = {SET_FS: 1, SET_GS: 2, GET_FS: 3, GET_GS: 4}[dispatch]
    proposed = list(snapshot)
    status = destination = copied = count = msr = apply = copyout = 0
    if action <= 2:
        if value >= LIMIT:
            status = MASK
        else:
            selected = action - 1
            proposed[selected], proposed[selected + 2] = value, 0
            msr, apply = 0xc0000100 + 2 * selected, 1
    else:
        destination, copied, count, copyout = value, snapshot[action - 3], 8, 1
    return [1, dispatch, action, status, option, value, *snapshot, *proposed,
            destination, copied, count, msr, apply, copyout]


def prediction(before, state, operation, length):
    """Separate byte/integer oracle; no native function or author is invoked."""
    if length != ROOT_BYTES:
        return -22 & MASK, before, list(state), False
    root = bytearray(before[GUARD_BYTES:GUARD_BYTES + ROOT_BYTES])
    snapshot = [state[0], state[1], state[3], state[4]]
    put(root, 80, *snapshot)
    binding, owner = read_words(root, 0, 8), read_words(root, 272, 40)
    valid = binding[0] == 1 and binding[7] == 0 and all(binding[i] for i in (1, 2, 4))
    after_state, applied, status = list(state), False, 0
    if operation == 0:
        if not valid or binding[5] != 0:
            status = -22
        elif any(owner):
            status = -16
        else:
            owner = [1, 0, *binding[1:5], 0, binding[6], *snapshot, *([0] * 28)]
            put(root, 272, *owner)
    else:
        option, value = read_words(root, 64, 2)
        dispatch = option & 0xffffffff
        if dispatch not in (SET_FS, SET_GS, GET_FS, GET_GS):
            status = 1
        else:
            plan = canonical_plan(option, value, snapshot)
            put(root, 112, *plan)
            if not valid or owner[0] != 1 or owner[39] != 0 or max(owner[10:12]) > 65535:
                status = -22
            elif binding[1:7] != owner[2:8]:
                status = -116
            elif owner[1] == 1:
                status = -16
            elif owner[1] == 3:
                status = -5
            elif not ((owner[1] == 0 and owner[6] == 0) or (owner[1] == 2 and owner[6] > 0)) or owner[38] != 0:
                status = -22
            elif owner[6] == MASK:
                status = -75
            elif dispatch in (GET_FS, GET_GS):
                status = -95
            elif plan[3]:
                status = -1
            elif owner[8:12] != snapshot:
                status = -116
            else:
                generation = owner[6] + 1
                material = read_words(root, 64, 26)
                owner[1], owner[6], owner[38] = 2, generation, 0
                owner[8:12], owner[12:38] = plan[10:14], material
                put(root, 272, *owner)
                put(root, 40, generation)
                selected = 0 if dispatch == SET_FS else 1
                after_state[selected], after_state[selected + 3] = value, 0
                receipt = [1, 2, dispatch, plan[17], value, *snapshot, state[2],
                           *plan[10:14], state[2], 0]
                put(root, 592, *receipt)
                root[720:784], root[784:912] = root[:64], root[592:720]
                put(root, 912, 0)
                applied = True
    put(root, 920, status)
    after = before[:GUARD_BYTES] + bytes(root) + before[GUARD_BYTES + ROOT_BYTES:]
    return status & MASK, after, after_state, applied


def source_paths():
    return set(native.source_paths()) | {Path(__file__).resolve(), BOOT, LINKER, DOC,
        Path(harness.__file__).resolve(), ROOT / 'tests/virtio_blk_legacy_support.py'}


def snapshot_sources(output):
    result = {}
    for path in sorted(source_paths()):
        name = str(path.relative_to(ROOT))
        original = identity(path)
        saved = output / 'inputs' / name
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(checked_bytes(original))
        result[name] = dict(original=original, saved=identity(saved))
    return result


def reread_sources(rows):
    assert set(rows) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for name, row in rows.items():
        assert identity(ROOT / name) == row['original']
        assert checked_bytes(row['saved']) == checked_bytes(row['original'])


def image_binding(component, linked_raw, boot_raw):
    raws = [checked_bytes(component['objects'][role]) for role in ROLES]
    ordered = [raws[i] for i in component['linked']['graph']['order']]
    bound = native.prelink.linked_binding(ordered, linked_raw)
    original_graph = native.elf(checked_bytes(component['linked_image']))['sections']['.text']['data']
    images = (elf(linked_raw), elf(boot_raw))
    assert [image['bits'] for image in images] == [64, 32]
    loads = harness.load_inventory(linked_raw, images[0])
    assert loads == harness.load_inventory(boot_raw, images[1])
    allocated, maps = [], []
    for parsed in images:
        symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
        maps.append(symbols)
        assert parsed['kind'] == 2 and parsed['entry'] == symbols['_start']
        allocated.append({name: (s['address'], s['size'], s['type'], s['flags'], s['data'])
                          for name, s in parsed['sections'].items() if s['flags'] & 2})
        assert not any(s['size'] for s in parsed['sections'].values() if s['type'] in (4, 9))
        for name in native.prelink.SECTIONS:
            assert parsed['sections'][name]['data'] == images[0]['sections'][name]['data']
            assert parsed['sections'][name]['flags'] == 0
        start, end = symbols['subject_text_begin'], symbols['subject_text_end']
        assert end - start == symbols['TLS_SUBJECT_BYTES'] == len(original_graph)
        assert section_bytes_at(parsed, start, end - start) == original_graph
        for stem, target in (('tls_initialize', native.EXPORTS[0]), ('tls_set', native.EXPORTS[1])):
            call, returned = symbols[stem + '_call_site'], symbols[stem + '_call_return']
            assert returned == call + 5
            assert section_bytes_at(parsed, call, 5) == b'\xe8' + struct.pack('<i', symbols[target] - call - 5)
            assert section_bytes_at(parsed, returned, 4) == bytes.fromhex('49 89 46 38')
            args = symbols[stem + '_arguments']
            expected = b'\x48\x8d\x3d' + struct.pack('<i', symbols['root_buffer'] - args - 7)
            expected += bytes.fromhex('49 8b 76 20')
            assert args + len(expected) == call and section_bytes_at(parsed, args, len(expected)) == expected
        call, returned = symbols['fixture_main_call'], symbols['fixture_main_return']
        assert returned == call + 5
        assert section_bytes_at(parsed, call, 5) == b'\xe8' + struct.pack('<i', symbols['run_cases'] - call - 5)
        reset = symbols['fixture_stack_reset']
        setup = b'\x48\x8d\x25' + struct.pack('<i', symbols['fixture_stack_top'] - reset - 7)
        setup += bytes.fromhex('31 ed 49 bc') + words(SENTINEL)
        assert reset + len(setup) == call and section_bytes_at(parsed, reset, len(setup)) == setup
        assert section_bytes_at(parsed, symbols['configurations'], CONFIGS * CONFIG_BYTES) == b''.join(
            words(*row) for row in configurations(symbols))
        assert section_bytes_at(parsed, symbols['header'], HEADER_BYTES) == b'HDTLSET1' + words(*header_words(len(original_graph)))
        assert section_bytes_at(parsed, symbols['gdt'], 32) == words(0, 0x00cf9a000000ffff,
            0x00cf92000000ffff, 0x00af9a000000ffff)
    assert maps[0] == maps[1] and allocated[0] == allocated[1]
    symbols = maps[0]
    extents = {name: (symbols[name], 4096) for name in
               ('pml4', 'pdpt', 'pd', 'fs_arena', 'user_gs_arena', 'kernel_gs_arena')}
    extents.update(root_allocation=(symbols['root_allocation'], ALLOCATION_BYTES),
        root_checkpoint=(symbols['root_checkpoint'], ROOT_BYTES),
        records=(symbols['records'], CONFIGS * STEPS * ROW_BYTES),
        subject_before=(symbols['subject_before'], len(original_graph)),
        subject_after=(symbols['subject_after'], len(original_graph)),
        fixture_stack=(symbols['fixture_stack'], 65536))
    assert symbols['root_buffer'] == symbols['root_allocation'] + GUARD_BYTES
    assert symbols['root_allocation_end'] == symbols['root_allocation'] + ALLOCATION_BYTES
    assert symbols['records_end'] == symbols['records'] + CONFIGS * STEPS * ROW_BYTES
    assert symbols['subject_observations_end'] == symbols['subject_after'] + len(original_graph)
    assert symbols['fixture_stack_top'] == symbols['fixture_stack'] + 65536
    assert symbols['fixture_stack'] % 16 == symbols['fixture_stack_top'] % 16 == 0
    ordered_extents = sorted(extents.values())
    assert all(a + n <= b for (a, n), (b, _) in zip(ordered_extents, ordered_extents[1:]))
    for name, (address, length) in extents.items():
        assert sum(row['flags'] == 6 and row['address'] <= address and
                   address + length <= row['address'] + row['memory_bytes'] for row in loads) == 1, name
    for config in configurations(symbols):
        assert config[3] in (0, 16) and config[4] in (0, 16)
        for value, arena in ((config[0], 'fs_arena'), (config[1], 'user_gs_arena'),
                             (config[2], 'kernel_gs_arena'), (config[5], 'fs_arena'), (config[6], 'user_gs_arena')):
            assert value == 0 or symbols[arena] <= value < symbols[arena] + 4096
        assert config[1] != config[2]
    return dict(original_graph_binding=bound, subject_bytes=len(original_graph),
                subject_sha256=sha(original_graph), symbols=symbols, load_segments=loads,
                fixed_roots={name: dict(address=a, bytes=n) for name, (a, n) in extents.items()},
                complete_load_bytes_equal=True, complete_allocated_sections_equal=True,
                complete_metadata_equal=True, symbols_equal=True,
                exact_public_argument_bytes=11, original_full_u64_result_stores=True)


def measure_guest_stack(component, linked_raw, decoder):
    parsed = elf(linked_raw)
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    regions = ((symbols['fixture_functions_start'], symbols['fixture_functions_end']),
               (symbols['subject_text_begin'], symbols['subject_text_end']))
    assert regions[0][0] == symbols['run_cases'] < regions[0][1] <= regions[1][0]
    instructions = {}
    for start, stop in regions:
        decoded = native.stack.decode(section_bytes_at(parsed, start, stop - start), start, decoder)
        assert not set(instructions).intersection(decoded)
        instructions.update(decoded)
    analyzer = native.stack.Analyzer(instructions, regions, symbols, -1, 65536)
    exports = {name: analyzer.function(symbols[name])['bytes'] for name in native.EXPORTS}
    assert exports == {name: row['export_stack_bytes'] for name, row in component['stack']['exports'].items()}
    observed = analyzer.function(symbols['run_cases'])
    assert observed['bytes'] == 40 + 8 + max(exports.values())
    assert observed['return_sites'] == 1 and not analyzer.handoff_sites
    calls = [row for row in observed['calls'] if row['target'] in {symbols[name] for name in native.EXPORTS}]
    assert len(calls) == 2 and all(row['caller_debt'] == 40 for row in calls)
    assert {row['address'] for row in calls} == {symbols['tls_initialize_call_site'], symbols['tls_set_call_site']}
    policy = native.stack.load_policy()
    assert (policy['minimum_capacity_multiple'], policy['additional_reserve_bytes']) == (3, 4096)
    maximum = 8 + observed['bytes']
    required = maximum * 3 + 4096
    assert required <= 65536
    return dict(status='PASS', exports=exports, fixture_frame_bytes=40, maximum_with_main_return_bytes=maximum,
                required_stack_bytes=required, fixed_stack_bytes=65536, minimum_capacity_multiple=3,
                additional_reserve_bytes=4096, stack_address=symbols['fixture_stack'], stack_top=symbols['fixture_stack_top'],
                all_reachable_synchronous_direct_calls_analyzed=True,
                hardware_exception_or_nesting_qualified=False, recursive_calls=0, indirect_calls=0,
                functions=[dict(row) for _, row in sorted(analyzer.functions.items())],
                reachable_instructions=len(analyzer.decoded_reachable), trap_sites=sorted(analyzer.trap_sites),
                checker=identity(native.stack.__file__), policy=identity(native.stack.POLICY), decoder=identity(decoder))


def compare_capture(raw, binding, graph_text):
    count = CONFIGS * STEPS
    assert len(raw) == HEADER_BYTES + count * ROW_BYTES + 2 * len(graph_text)
    assert raw[:HEADER_BYTES] == b'HDTLSET1' + words(*header_words(len(graph_text)))
    text_at = HEADER_BYTES + count * ROW_BYTES
    assert raw[text_at:text_at + len(graph_text)] == raw[text_at + len(graph_text):] == graph_text
    symbols, rows = binding['symbols'], []
    counters = dict(entries=0, initialize_successes=0, applied_observations=0,
                    logical_refusals=0, shape_refusals=0, set_fs_applied=0, set_gs_applied=0,
                    selected_data16_cleared=0, high_option_applied=0, generation_advances=0,
                    old_applied_receipt_preserved_on_refusal=0, unchanged_base_applied=0)
    for index, config in enumerate(configurations(symbols)):
        current, state = initial_allocation(config, index), list(config[:5])
        for sequence in range(STEPS):
            before, args = prepare(current, config, sequence)
            operation, length, option, desired = args
            result, after, following, applied = prediction(before, state, operation, length)
            ordinal = index * STEPS + sequence
            at = HEADER_BYTES + ordinal * ROW_BYTES
            row = read_words(raw, at, 36)
            assert row[:8] == [ordinal, index, sequence, *args, result], ('header', ordinal)
            hardware_before, hardware_after = row[8:16], row[16:24]
            assert hardware_before[:5] == state and hardware_after[:5] == following, ('hardware', ordinal)
            for observed in (hardware_before, hardware_after):
                assert observed[5] & 0x600 == 0 and observed[5] & 2
                assert observed[6] == 0x18
                assert observed[7] == symbols['fixture_stack_top'] - 48
            expected_saved = [sequence, symbols['fixture_stack_top'] - 16, SENTINEL,
                              index, symbols['records'] + ordinal * ROW_BYTES,
                              symbols['configurations'] + index * CONFIG_BYTES]
            assert row[24:30] == row[30:36] == expected_saved, ('callee saved', ordinal)
            actual_before = raw[at + 288:at + 1408]
            actual_after = raw[at + 1408:at + ROW_BYTES]
            assert actual_before == before, ('complete allocation before', ordinal)
            assert actual_after == after, ('complete allocation after', ordinal)
            old_root, new_root = (value[GUARD_BYTES:GUARD_BYTES + ROOT_BYTES] for value in (before, after))
            assert new_root[64:80] == old_root[64:80] and new_root[928:] == old_root[928:]
            assert hardware_before[2] == hardware_after[2]
            old_generation, generation = read_words(old_root, 320, 1)[0], read_words(new_root, 320, 1)[0]
            if applied:
                selected = 0 if option & 0xffffffff == SET_FS else 1
                assert result == 0 and generation == old_generation + 1
                assert read_words(new_root, 40, 1)[0] == generation
                assert read_words(new_root, 280, 1) == [2]
                assert read_words(new_root, 336, 4) == [following[0], following[1], following[3], following[4]]
                assert new_root[368:576] == new_root[64:272]
                assert new_root[720:784] == new_root[:64]
                assert new_root[784:912] == new_root[592:720] and read_words(new_root, 912, 2) == [0, 0]
                counters['applied_observations'] += 1
                counters['set_fs_applied' if selected == 0 else 'set_gs_applied'] += 1
                counters['selected_data16_cleared'] += int(state[selected + 3] == 16)
                counters['high_option_applied'] += int(option > 0xffffffff)
                counters['generation_advances'] += 1
                counters['unchanged_base_applied'] += int(state[selected] == following[selected])
            elif result == 0:
                assert operation == 0 and sequence == 0 and generation == 0
                counters['initialize_successes'] += 1
            else:
                assert not applied and following == state
                assert old_root[272:592] == new_root[272:592]
                assert old_root[592:920] == new_root[592:920]
                assert read_words(old_root, 600, 1) == [2]
                counters['logical_refusals'] += 1
                counters['shape_refusals'] += int(length != ROOT_BYTES)
                counters['old_applied_receipt_preserved_on_refusal'] += 1
            counters['entries'] += 1
            rows.append(dict(ordinal=ordinal, configuration=index, sequence=sequence,
                operation=operation, length=length, option=option, desired=desired, result=result,
                applied=applied, owner_generation_before=old_generation, owner_generation_after=generation,
                hardware_before=hardware_before, hardware_after=hardware_after,
                complete_allocation_before_sha256=sha(before), complete_allocation_after_sha256=sha(after)))
            if 5 <= sequence <= 18:
                assert following == state
            else:
                current = after
            state = following
        assert read_words(current, GUARD_BYTES + 320, 1) == [9]
    assert counters['entries'] == count and counters['applied_observations'] == 36
    assert counters['initialize_successes'] == 4 and counters['logical_refusals'] == 56
    assert counters['shape_refusals'] == 12 and counters['selected_data16_cleared'] == 4
    assert counters['high_option_applied'] == 8 and counters['generation_advances'] == 36
    return dict(**counters, rows=rows, complete_root_bytes_compared=2 * count * ROOT_BYTES,
                complete_guard_and_spare_bytes_compared=2 * count * (ALLOCATION_BYTES - ROOT_BYTES),
                observed_hardware_states=2 * count, loaded_graph_sha256=sha(graph_text),
                complete_loaded_graph_text_unchanged=True, additional_subject_calls_during_comparison=0)


TOTAL_KEYS = ('entries', 'initialize_successes', 'applied_observations', 'logical_refusals',
              'shape_refusals', 'set_fs_applied', 'set_gs_applied', 'selected_data16_cleared',
              'high_option_applied', 'generation_advances', 'old_applied_receipt_preserved_on_refusal',
              'unchanged_base_applied', 'complete_root_bytes_compared',
              'complete_guard_and_spare_bytes_compared', 'observed_hardware_states')


def totals(cases):
    return {name: sum(case['observations'][name] for case in cases) for name in TOTAL_KEYS}


def build(output, *, native_report, qemu, qemu_binary=None):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    native_path = Path(native_report).resolve()
    assert output not in native_path.parents
    report = dict(schema=SCHEMA, status='FAIL', **SCOPE, commands=[], cases=[])

    def run(label, argv, *, expected=0, pass_fds=(), timeout=60):
        argv = list(map(str, argv))
        stem = output / 'commands' / label
        stem.parent.mkdir(parents=True, exist_ok=True)
        row = dict(label=label, argv=argv, expected_returncode=expected)
        report['commands'].append(row)
        result = subprocess.run(argv, cwd=ROOT, env=dict(os.environ, LC_ALL='C'), pass_fds=pass_fds,
                                capture_output=True, timeout=timeout)
        stem.with_suffix('.stdout').write_bytes(result.stdout)
        stem.with_suffix('.stderr').write_bytes(result.stderr)
        row.update(returncode=result.returncode, stdout=identity(stem.with_suffix('.stdout')),
                   stderr=identity(stem.with_suffix('.stderr')))
        write_json(stem.with_suffix('.json'), row)
        assert result.returncode == expected, (row, result.stderr[-2000:])
        if label in ('assemble', 'link', 'convert'):
            assert not result.stdout and not result.stderr, row
        return row

    try:
        component = native.verify(json.loads(native_path.read_bytes()))
        report['native_report'] = identity(native_path)
        saved = output / 'native-report.json'
        saved.write_bytes(checked_bytes(report['native_report']))
        report['saved_native_report'] = identity(saved)
        report['source_inputs'] = snapshot_sources(output)
        tools = {name: harness.executable(name) for name in ('as', 'ld', 'objcopy', 'objdump')}
        report['tools'] = {name: identity(path) for name, path in tools.items()}
        qemu = harness.executable(qemu)
        binary = harness.executable(qemu_binary) if qemu_binary else qemu
        assert binary.read_bytes().startswith(b'\x7fELF') and sha(binary.read_bytes()) == harness.QEMU_SHA256
        version = run('qemu-version', [qemu, '--version'])
        version_text = checked_bytes(version['stdout']).decode('utf-8')
        assert '10.0.13' in version_text
        report['qemu'] = dict(invoker=identity(qemu), binary=identity(binary), version=version_text)
        graph_text = native.elf(checked_bytes(component['linked_image']))['sections']['.text']['data']
        observer, linked, boot = (output / name for name in ('observer.o', 'guest64.elf', 'guest32.elf'))
        run('assemble', [tools['as'], '--64', '--defsym', 'TLS_SUBJECT_BYTES=' + str(len(graph_text)), '-o', observer, BOOT])
        parsed = elf(observer.read_bytes())
        assert {name for name, row in parsed['symbols'].items() if row['section'] == 0} == {*native.EXPORTS, 'subject_text_begin'}
        objects = [component['objects'][role] for role in ROLES]
        with native.prelink.admitted_objects(output / 'admission', [row['path'] for row in objects],
                                            [row['sha256'] for row in objects], component['core_compiler']['path']) as admitted:
            assert admitted['inventory'] == component['linked']['graph'] and admitted['seals'] == 15
            run('link', [tools['ld'], '-nostdlib', '--no-undefined', '-z', 'noexecstack',
                         '-z', 'max-page-size=0x1000', '-T', LINKER, '-o', linked, observer,
                         *admitted['paths']], pass_fds=admitted['descriptors'])
            report['admission'] = dict(gate=admitted['gate'], graph=admitted['inventory'], seals=admitted['seals'],
                object_roles=list(ROLES), object_sha256=[row['sha256'] for row in objects],
                original_objects_sealed_before_gate_and_link=True)
        report['admission_files'] = {path.name: identity(path) for path in sorted((output / 'admission').iterdir()) if path.is_file()}
        run('convert', [tools['objcopy'], '-O', 'elf32-i386', linked, boot])
        report['observer_object'], report['linked_image'], report['boot_image'] = map(identity, (observer, linked, boot))
        binding = image_binding(component, linked.read_bytes(), boot.read_bytes())
        report['image_binding'] = binding
        report['guest_stack'] = measure_guest_stack(component, linked.read_bytes(), tools['objdump'])
        for machine in MACHINES:
            command = run(machine, harness.qemu_command(qemu, machine, boot), expected=33)
            assert checked_bytes(command['stderr']) == b''
            observed = compare_capture(checked_bytes(command['stdout']), binding, graph_text)
            report['cases'].append(dict(machine=machine, status='PASS', command_label=machine,
                                        capture=command['stdout'], observations=observed))
        report['totals'] = totals(report['cases'])
        report.update(guest_executions=len(report['cases']), native_gate_calls=1,
                      additional_subject_compilations=0, normal_component_qualified=True,
                      complete_original_five_object_graph_qualified=True,
                      preserved_profile_contracts=[1, 7, 8, 9], additional_subject_calls_during_replay=0)
        reread_sources(report['source_inputs'])
        assert native.verify(json.loads(checked_bytes(report['native_report']))) == component
        assert {name: identity(path) for name, path in tools.items()} == report['tools']
        assert identity(qemu) == report['qemu']['invoker'] and identity(binary) == report['qemu']['binary']
        for key in ('observer_object', 'linked_image', 'boot_image'):
            checked_bytes(report[key])
        inventory = {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob('*')) if path.is_file()}
        write_json(output / 'artifacts.json', inventory)
        report.update(status='PASS', artifacts=identity(output / 'artifacts.json'), artifact_files_reread=len(inventory))
        write_json(output / 'report.json', report)
        verify(output / 'report.json')
        return report
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        write_json(output / 'report.json', report)
        raise


def verify(path):
    """Reread complete saved evidence without another subject call or guest boot."""
    path = Path(path).resolve()
    original = path.read_bytes()
    report = json.loads(original)
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    for key, expected in SCOPE.items():
        assert type(report[key]) is type(expected) and report[key] == expected
    component = native.verify(json.loads(checked_bytes(report['native_report'])))
    assert checked_bytes(report['native_report']) == checked_bytes(report['saved_native_report'])
    reread_sources(report['source_inputs'])
    assert set(report['tools']) == {'as', 'ld', 'objcopy', 'objdump'}
    for row in report['tools'].values(): checked_bytes(row)
    checked_bytes(report['qemu']['invoker'])
    binary = checked_bytes(report['qemu']['binary'])
    assert binary.startswith(b'\x7fELF') and sha(binary) == harness.QEMU_SHA256
    assert '10.0.13' in report['qemu']['version']
    objects = [component['objects'][role] for role in ROLES]
    raws = list(map(checked_bytes, objects))
    admission = report['admission']
    assert admission['object_roles'] == list(ROLES)
    assert admission['object_sha256'] == [row['sha256'] for row in objects]
    assert admission['seals'] == 15 and admission['original_objects_sealed_before_gate_and_link'] is True
    files = report['admission_files']
    for row in files.values(): checked_bytes(row)
    assert checked_bytes(files['objects.bundle']) == native.prelink.bundle(raws)
    assert native.prelink.inspect_order(raws, checked_bytes(files['gate-output.bin'])) == admission['graph'] == component['linked']['graph']
    lock = json.loads(native.prelink.LOCK.read_bytes())
    assert checked_bytes(files['gate.hepta']) == native.prelink.SOURCE.read_bytes()
    gate_object = checked_bytes(files['gate.o'])
    assert checked_bytes(files['gate.stdout']) == gate_object and checked_bytes(files['gate.stderr']) == b''
    assert sha(gate_object) == lock['object_sha256']
    gate_text = native.elf(gate_object)['sections']['.text']['data']
    assert sha(gate_text) == lock['text_sha256']
    assert native.elf(checked_bytes(files['gate.so']))['sections']['.text']['data'] == gate_text
    assert admission['gate']['source_sha256'] == lock['source_sha256']
    assert admission['gate']['object_sha256'] == lock['object_sha256']
    assert admission['gate']['compiler_sha256'] == lock['compiler_sha256']
    assert admission['gate']['lock_sha256'] == sha(native.prelink.LOCK.read_bytes())
    checked_bytes(report['observer_object'])
    linked, boot = checked_bytes(report['linked_image']), checked_bytes(report['boot_image'])
    binding = image_binding(component, linked, boot)
    assert report['image_binding'] == binding
    assert report['guest_stack'] == measure_guest_stack(component, linked, report['tools']['objdump']['path'])
    commands = {row['label']: row for row in report['commands']}
    assert list(commands) == ['qemu-version', 'assemble', 'link', 'convert', *MACHINES]
    for row in commands.values():
        assert row['returncode'] == row['expected_returncode']
        checked_bytes(row['stdout'])
        assert checked_bytes(row['stderr']) == b''
    assert commands['qemu-version']['argv'] == [report['qemu']['invoker']['path'], '--version']
    assert checked_bytes(commands['qemu-version']['stdout']).decode('utf-8') == report['qemu']['version']
    graph_text = native.elf(checked_bytes(component['linked_image']))['sections']['.text']['data']
    assert commands['assemble']['argv'] == [report['tools']['as']['path'], '--64', '--defsym',
        'TLS_SUBJECT_BYTES=' + str(len(graph_text)), '-o', report['observer_object']['path'], str(BOOT)]
    link_prefix = [report['tools']['ld']['path'], '-nostdlib', '--no-undefined', '-z', 'noexecstack',
        '-z', 'max-page-size=0x1000', '-T', str(LINKER), '-o', report['linked_image']['path'], report['observer_object']['path']]
    link_args = commands['link']['argv']
    assert link_args[:len(link_prefix)] == link_prefix and len(link_args) == len(link_prefix) + len(ROLES)
    descriptors = link_args[len(link_prefix):]
    assert len(set(descriptors)) == len(ROLES)
    assert all(value.startswith('/proc/self/fd/') and value[14:].isdecimal() for value in descriptors)
    assert commands['convert']['argv'] == [report['tools']['objcopy']['path'], '-O', 'elf32-i386',
                                           report['linked_image']['path'], report['boot_image']['path']]
    for label in ('assemble', 'link', 'convert'):
        assert commands[label]['expected_returncode'] == 0 and checked_bytes(commands[label]['stdout']) == b''
    assert [case['machine'] for case in report['cases']] == list(MACHINES)
    for case in report['cases']:
        assert case['status'] == 'PASS' and case['command_label'] == case['machine']
        command = commands[case['command_label']]
        assert command['expected_returncode'] == 33
        assert command['argv'] == harness.qemu_command(report['qemu']['invoker']['path'], case['machine'], report['boot_image']['path'])
        assert case['capture'] == command['stdout']
        assert case['observations'] == compare_capture(checked_bytes(case['capture']), binding, graph_text)
    assert report['totals'] == totals(report['cases'])
    assert report['guest_executions'] == len(report['cases']) == 2 and report['native_gate_calls'] == 1
    assert report['additional_subject_compilations'] == report['additional_subject_calls_during_replay'] == 0
    assert report['normal_component_qualified'] is report['complete_original_five_object_graph_qualified'] is True
    assert report['preserved_profile_contracts'] == [1, 7, 8, 9]
    inventory = json.loads(checked_bytes(report['artifacts']))
    assert len(inventory) == report['artifact_files_reread']
    for name, row in inventory.items():
        assert identity(path.parent / name) == row
    assert path.read_bytes() == original
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--qemu-binary', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify', type=Path)
    args = parser.parse_args()
    if args.verify:
        result = verify(args.verify)
    else:
        if args.native_report is None or args.qemu is None or args.output is None:
            parser.error('--native-report, --qemu and --output are required for guest observations')
        result = build(args.output, native_report=args.native_report, qemu=args.qemu, qemu_binary=args.qemu_binary)
    print(json.dumps(dict(status=result['status'], guest_executions=result['guest_executions'],
                          required_stack_bytes=result['guest_stack']['required_stack_bytes'], **result['totals']), sort_keys=True))


if __name__ == '__main__':
    main()
