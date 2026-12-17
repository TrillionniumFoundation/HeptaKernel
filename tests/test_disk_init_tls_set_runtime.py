#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise real user TLS SET through the complete disk-init syscall entry.

The independent user ELF is authored after the runtime is frozen. User-owned
records observe every return and real FS/GS loads; QMP observes the final CPU,
the complete resident TLS root and all original runtime/storage invariants.
"""
from __future__ import annotations
import argparse
import json
import re
import struct
import sys
import time
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS runtime qualification requires assertions')
import disk_init_runtime_support as support
import test_disk_init_runtime as baseline
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable

ROOT, MASK, words, sha = support.ROOT, support.MASK, support.words, support.sha
SET_GS, SET_FS, GET_FS, GET_GS = 4097, 4098, 4099, 4100
LIMIT = 0x7ffffffff000
HIGH = 0x13579bdf00000000
OBSERVATIONS = 8192
OBSERVATION_BYTES = 32
FS_DATA_SELECTOR, GS_DATA_SELECTOR = 1, 2
FS_NULL_SELECTOR, GS_NULL_SELECTOR = 4, 8
READ_FS, READ_GS = 16, 32
BOTH = READ_FS | READ_GS
CALLS = 34


def plan(variant):
    """Requests and legal CPL3 selector changes, independent of native code."""
    assert variant in ('a', 'b')
    rows = []
    def add(label, nr, first, second, actions=0):
        index = len(rows)
        rows.append(dict(label=label, nr=nr, rdi=first, rsi=second,
                         rdx=0x6172636800000000 | index,
                         r10=0x746c730000000000 | index,
                         fill=(31 + 17 * index) & 255, tls_actions=actions))
    def query(label, actions=0, nr=72):
        # F_GETFD follows the original VFS path and leaves descriptor ownership
        # unchanged. getpid uses another process fast path and is not substituted.
        add(label, nr, 0, 1, actions)
    def setting(label, option, value, actions=0, nr=158):
        add(label, nr, option, value, actions)
    data = support.DATA
    query('initial-fcntl')
    setting('set-fs-mapped', SET_FS, data + 16, READ_FS)
    setting('set-gs-mapped', SET_GS, data + 64, BOTH)
    query('interleaved-fcntl', BOTH)
    setting('full-option-fs', HIGH | SET_FS, data + 3, BOTH)
    setting('full-option-gs-and-number', HIGH | SET_GS, data + 67, BOTH, HIGH | 158)
    setting('refuse-fs-exclusive-limit', SET_FS, LIMIT, BOTH)
    setting('refuse-gs-full-u64', SET_GS, MASK, BOTH)
    setting('set-fs-high-full64', SET_FS, 0x123400008000, READ_GS)
    setting('get-fs-full64-copyout', GET_FS, data + 128, READ_GS)
    setting('restore-fs-mapped', SET_FS, data + 96, BOTH)
    setting('refuse-gs-kernel-address', SET_GS, 0xffff800000000000, BOTH)
    query('user-loads-fs-data-selector', FS_DATA_SELECTOR | READ_GS)
    setting('set-fs-after-user-selector', SET_FS, data + 128, BOTH)
    query('user-loads-gs-data-selector', GS_DATA_SELECTOR | READ_FS)
    setting('set-gs-after-user-selector', SET_GS, data + 160, BOTH)
    setting('set-fs-after-user-null-selector', SET_FS, data + 129, FS_NULL_SELECTOR | BOTH)
    setting('set-gs-after-user-null-selector', SET_GS, data + 161, GS_NULL_SELECTOR | BOTH)
    setting('set-fs-zero', SET_FS, 0, READ_GS)
    setting('set-gs-zero', SET_GS, 0)
    query('interleaved-zero-bases')
    setting('set-fs-mapped-again', SET_FS, data + 200, READ_FS)
    setting('set-gs-mapped-again', SET_GS, data + 208, BOTH)
    setting('set-fs-last-admitted-byte', SET_FS, LIMIT - 1, READ_GS)
    setting('refuse-fs-after-boundary-success', SET_FS, LIMIT, READ_GS)
    setting('restore-fs-after-boundary', SET_FS, data + 224, BOTH)
    setting('set-gs-last-admitted-byte', SET_GS, LIMIT - 1, READ_FS)
    setting('refuse-gs-after-boundary-success', SET_GS, LIMIT, READ_FS)
    setting('restore-gs-after-boundary', SET_GS, data + 232, BOTH)
    query('full-number-fcntl', BOTH, HIGH | 72)
    if variant == 'a':
        setting('final-fs-mapped', SET_FS, data + 240, BOTH)
        setting('final-gs-mapped', SET_GS, data + 248, BOTH)
        setting('get-gs-full64-copyout', GET_GS, data + 120, BOTH)
        query('final-fcntl-mapped', BOTH)
    else:
        setting('final-fs-high-full64', SET_FS, 0x123456700000, READ_GS)
        setting('final-gs-high-full64', SET_GS, 0x234567800000)
        setting('get-gs-full64-copyout', GET_GS, data + 120)
        query('final-fcntl-high-bases')
    assert len(rows) == CALLS
    assert support.RESULT_OFFSET + CALLS * 160 < OBSERVATIONS
    assert OBSERVATIONS + CALLS * OBSERVATION_BYTES < support.SCRATCH_OFFSET
    return rows


def user_program(output, frozen, variant):
    output = Path(output)
    output.mkdir()
    rows = plan(variant)
    original = support.user_program(output / 'scaffold', frozen, variant, plan=rows)
    source = Path(original['source']['path']).read_text()
    initial = '    movw $0x3b,%ax\n    movw %ax,%gs\n'
    assert source.count(initial) == 1
    source = source.replace(initial, '    movw $0x3b,%ax\n    movw %ax,%fs\n    movw %ax,%gs\n')
    before = """user_loop:
    movq USER_COUNTER,%rax
    leaq tls_actions(%rip),%rdx
    movq (%rdx,%rax,8),%r11
    testq $1,%r11
    jz .Lno_fs_data
    movw $0x3b,%ax
    movw %ax,%fs
.Lno_fs_data:
    testq $2,%r11
    jz .Lno_gs_data
    movw $0x3b,%ax
    movw %ax,%gs
.Lno_gs_data:
    testq $4,%r11
    jz .Lno_fs_null
    movw $0x3b,%ax
    movw %ax,%fs
    xorl %eax,%eax
    movw %ax,%fs
.Lno_fs_null:
    testq $8,%r11
    jz .Lno_gs_null
    movw $0x3b,%ax
    movw %ax,%gs
    xorl %eax,%eax
    movw %ax,%gs
.Lno_gs_null:
"""
    assert source.count('user_loop:\n') == 1
    source = source.replace('user_loop:\n', before)
    after = """    movq USER_COUNTER,%rax
    leaq tls_actions(%rip),%rdx
    movq (%rdx,%rax,8),%r11
    movq %rax,%rdi
    shlq $5,%rdi
    addq $TLS_RECORDS_ADDRESS,%rdi
    xorl %eax,%eax
    movw %fs,%ax
    movq %rax,0(%rdi)
    xorl %eax,%eax
    movw %gs,%ax
    movq %rax,8(%rdi)
    movq $0,16(%rdi)
    movq $0,24(%rdi)
    testq $16,%r11
    jz .Lno_fs_read
    movq %fs:0,%rax
    movq %rax,16(%rdi)
.Lno_fs_read:
    testq $32,%r11
    jz .Lno_gs_read
    movq %gs:0,%rax
    movq %rax,24(%rdi)
.Lno_gs_read:
""".replace('TLS_RECORDS_ADDRESS', str(support.DATA + OBSERVATIONS))
    copied = '    cld\n    rep movsq\n'
    assert source.count(copied) == 1
    source = source.replace(copied, copied + after)
    note = '\n.section .note.GNU-stack,"",@progbits\n'
    assert source.count(note) == 1
    source = source.replace(note, f"""
.balign 8
tls_actions: .incbin "tls-actions.bin"
tls_actions_end:
.if tls_actions_end-tls_actions != {CALLS * 8}
.error "TLS observation plan must contain one u64 per syscall"
.endif
""" + note)
    (output / 'syscall-plan.bin').write_bytes((output / 'scaffold/syscall-plan.bin').read_bytes())
    (output / 'tls-actions.bin').write_bytes(words(*(row['tls_actions'] for row in rows)))
    source_path, obj, linked = output / 'user.S', output / 'user.o', output / 'user-linked.elf'
    source_path.write_text(source)
    commands = []
    support.fixtures.command(output, 'assemble-user', ['as', '--64', '-I', output, '-o', obj, source_path], commands)
    entry = original['entry']
    support.fixtures.command(output, 'link-user', ['ld', '-nostdlib', '-z', 'noexecstack',
        '-Ttext=' + hex(entry), '--entry=_start', '-o', linked, obj], commands)
    support.fixtures.command(output, 'disassemble-user', ['objdump', '-dr', linked], commands)
    parsed = support.elf(linked.read_bytes())
    code = parsed['sections']['.text']['data']
    symbols = {name: parsed['symbols'][name]['value'] for name in original['symbols']}
    assert symbols['_start'] == symbols['user_page'] == entry
    assert original['entry_offset'] + len(code) <= 4096
    assert code[symbols['user_syscall'] - entry:symbols['user_return'] - entry] == b'\x0f\x05'
    assert code[symbols['user_pause'] - entry:symbols['user_pause'] - entry + 2] == b'\xf3\x90'
    image = bytearray(Path(original['path']).read_bytes())
    image[original['entry_offset']:4096] = bytes(4096 - original['entry_offset'])
    image[original['entry_offset']:original['entry_offset'] + len(code)] = code
    struct.pack_into('<Q', image, 64 + 32, original['entry_offset'] + len(code))
    assert support.disk.elf_oracle.reference(bytes(image)) == 0
    path = output / 'init.elf'
    path.write_bytes(image)
    result = {**original, **support.identity(path), 'symbols': symbols,
              'code_sha256': sha(code), 'code_bytes': len(code),
              'code_file_bytes': original['entry_offset'] + len(code),
              'source': support.identity(source_path), 'object': support.identity(obj),
              'linked': support.identity(linked), 'commands': commands,
              'scaffold': support.identity(output / 'scaffold/program.json'),
              'tls_actions': support.identity(output / 'tls-actions.bin'),
              'created_monotonic_ns': time.monotonic_ns(),
              'tls_record_bytes': OBSERVATION_BYTES, 'tls_records_offset': OBSERVATIONS,
              'full_user_return_records': True, 'actual_segment_loads': True,
              'completion': 'user-owned pause loop observed externally; no kernel completion service'}
    assert result['created_monotonic_ns'] > frozen
    support.write_json(output / 'program.json', result)
    return result


def prediction(fixture, active_gs):
    """Integer/byte oracle: no HIA author, compiler, native execution or dump."""
    program = fixture['program']
    assert program['plan'] == plan(program['variant'])
    image = Path(program['path']).read_bytes()
    assert len(image) == program['bytes'] and sha(image) == program['sha256']
    initial_data = bytearray(image[4096:4352])
    payloads = []
    for path in ('/vfs/alpha.bin', '/vfs/beta.bin'):
        row = fixture['files'][path]
        data = Path(row['payload_path']).read_bytes()
        assert len(data) == row['size'] and sha(data) == row['sha256']
        payloads.append(data)
    host, raw = support.host, support.raw
    model = host.imported_model(*payloads)
    canonical = host.canonical(model)
    arena, packet = bytes(4192), bytes(224)
    hardware = [0, 0, 0x3b, 0x3b]
    root = bytearray(1024)
    generation = successful = denied = delegated = copied_gets = 0
    rows = []
    def put(at, *values):
        root[at:at + 8 * len(values)] = words(*values)
    for index, call in enumerate(program['plan']):
        action = call['tls_actions']
        for bit, selected, selector in ((FS_DATA_SELECTOR, 0, 0x3b),
                                        (GS_DATA_SELECTOR, 1, 0x3b),
                                        (FS_NULL_SELECTOR, 0, 0),
                                        (GS_NULL_SELECTOR, 1, 0)):
            if action & bit:
                # Null-selector actions first load the flat user-data selector,
                # making the base zero before the subsequent null load.
                hardware[selected], hardware[selected + 2] = 0, selector
        before = list(hardware)
        put(80, *before)
        if index == 0:
            put(0, 1, 1, 1, 0, 1, 0, active_gs, 0)
            put(272, 1, 0, 1, 1, 0, 1, 0, active_gs, *before)
        else:
            put(336, *before)
        number, option = call['nr'] & 0xffffffff, call['rdi'] & 0xffffffff
        is_set = number == 158 and option in (SET_FS, SET_GS)
        is_get = number == 158 and option in (GET_FS, GET_GS)
        handled = is_set or is_get
        rip = program['symbols']['user_return']
        regs = dict(raw.SEEDS, rax=call['nr'], rdi=call['rdi'], rsi=call['rsi'],
                    rdx=call['rdx'], r10=call['r10'], rcx=rip, r11=0x202, rsp=support.USER_RSP)
        captured = words(*(regs[name] for name in raw.RAW_ORDER),
                         rip, 0x43, 0x202, support.USER_RSP, 0x3b)
        saved = words(*(regs[name] for name in raw.SAVED_ORDER))
        user = bytearray(bytes([call['fill']]) * 4096)
        user[32:40], user[64:72] = b'alpha\0\0\0', b'beta\0\0\0\0'
        if is_set:
            selected = 0 if option == SET_FS else 1
            value = call['rsi']
            put(64, call['rdi'], value)
            after = list(before)
            invalid = value >= LIMIT
            if not invalid:
                after[selected], after[selected + 2] = value, 0
            target_msr = 0 if invalid else 0xc0000100 + 2 * selected
            proposed = [1, option, selected + 1, MASK if invalid else 0,
                        call['rdi'], value, *before, *after, 0, 0, 0,
                        target_msr, int(not invalid), 0]
            assert len(proposed) == 20
            put(112, *proposed)
            if invalid:
                result = MASK
                denied += 1
            else:
                generation += 1
                successful += 1
                put(40, generation)
                frozen = bytes(root[64:272])
                put(272, 1, 2, 1, 1, 0, 1, generation, active_gs, *after)
                root[368:576] = frozen
                put(576, 0, 0)
                receipt = [1, 2, option, target_msr, value, *before, active_gs,
                           *after, active_gs, 0]
                assert len(receipt) == 16
                put(592, *receipt)
                root[720:784] = root[:64]
                root[784:912] = root[592:720]
                put(912, 0)
                hardware = after
                result = 0
            put(920, result)
        elif is_get:
            selected = 0 if option == GET_FS else 1
            address = call['rsi']
            offset = address - support.DATA
            assert 0 <= offset <= len(initial_data) - 8
            retained_owner = bytes(root[272:928])
            put(64, call['rdi'], address)
            put(112, 1, option, 3 + selected, 0, call['rdi'], address,
                *before, *before, address, before[selected], 8, 0, 0, 1)
            initial_data[offset:offset + 8] = words(before[selected])
            arena = arena[:96] + words(before[selected]) + arena[104:]
            assert root[272:928] == retained_owner
            copied_gets += 1
            result = 0
        else:
            delegated += 1
            result, packet, arena, canonical = support.unified.model_result(
                model, saved + host.namespace(), bytes(user) + arena[4096:], canonical)
            user = bytearray(arena[:4096])
            assert number == 72 and host.signed(result) == -9, (index, number, result)
        observation = [hardware[2], hardware[3], 0, 0]
        for bit, selected in ((READ_FS, 0), (READ_GS, 1)):
            if action & bit:
                offset = hardware[selected] - support.DATA
                assert 0 <= offset <= len(initial_data) - 8, (index, selected, hardware)
                observation[2 + selected] = int.from_bytes(initial_data[offset:offset + 8], 'little')
        returned = dict(regs, rax=result)
        registers = words(*(returned[name] for name in raw.RAW_ORDER),
                          support.USER_RSP, 0x202, 0x43, 0x3b, hardware[3])
        rows.append(dict(index=index, cycle=0, label=call['label'], result=result,
            signed_result=host.signed(result), raw_before=captured,
            raw_after=captured[:112] + words(result) + captured[120:], saved=saved,
            packet=packet, arena=arena, state=canonical, user=bytes(user),
            user_registers=registers, bridge_called=not handled,
            tls_observation=words(*observation), before_tls=before,
            after_tls=list(hardware), tls_generation=generation,
            initial_user_data=bytes(initial_data),
            tls_root_sha256=sha(bytes(root))))
    assert len(rows) == CALLS and rows[-1]['bridge_called']
    assert root[928:] == bytes(96)
    assert root[336:368] == words(*hardware)
    assert generation == successful
    return dict(calls=rows, root=bytes(root), hardware=hardware,
                successful_sets=successful, invalid_sets=denied,
                delegated=delegated, successful_gets=copied_gets, generation=generation,
                segment_reads=sum(bool(row['tls_actions'] & bit)
                                  for row in program['plan'] for bit in (READ_FS, READ_GS)))


def extend_expected_data(data, rows, fixture):
    assert len(data) == support.DATA_BYTES and len(rows) == CALLS
    assert fixture['program']['tls_record_bytes'] == OBSERVATION_BYTES
    assert len(rows[-1]['initial_user_data']) == 256
    data[:256] = rows[-1]['initial_user_data']
    for row in rows:
        at = OBSERVATIONS + row['index'] * OBSERVATION_BYTES
        assert data[at:at + OBSERVATION_BYTES] == bytes(OBSERVATION_BYTES)
        assert len(row['tls_observation']) == OBSERVATION_BYTES
        data[at:at + OBSERVATION_BYTES] = row['tls_observation']


def cpu_tls(text):
    fields = {}
    for name in ('FS', 'GS'):
        matches = re.findall(r'^' + name + r'\s*=([0-9a-fA-F]{4})\s+([0-9a-fA-F]{16})\s+', text, re.M)
        assert len(matches) == 1, (name, matches, text)
        fields[name.lower()] = dict(selector=int(matches[0][0], 16),
                                    base=int(matches[0][1], 16))
    return fields


def run_case(output, case, args, built, frozen):
    output.mkdir()
    report = dict(case=case, status='FAIL', runtime_image=built['executable']['image'])
    def save():
        support.write_json(output / 'report.json', report)
    try:
        program = user_program(output / 'program', frozen, case['variant'])
        fixture = support.make_disk(output / 'disk', program, case['block_size'], frozen)
        initial_disk = Path(fixture['image']).read_bytes()
        symbols = built['physical_binding']['symbols']
        expected = prediction(fixture, symbols['gs_descriptor'])
        support.write_json(output / 'expected-tls-history.json', dict(
            root_hex=expected['root'].hex(), final_hardware=expected['hardware'],
            generation=expected['generation'],
            rows=[{key: (row[key].hex() if isinstance(row[key], bytes) else row[key])
                   for key in ('index', 'label', 'result', 'signed_result', 'before_tls',
                               'after_tls', 'tls_generation', 'tls_observation', 'tls_root_sha256')}
                  for row in expected['calls']]))
        report.update(program=program, fixture=fixture, disk_before_sha256=sha(initial_disk),
                      created_after_runtime_and_observer_freeze=program['created_monotonic_ns'] > frozen)
        save()
        machine = support.run_machine(output, case['board'], 64, args.qemu, built,
                                      fixture, readonly=case['readonly'])
        report['machine'] = machine
        save()
        observations = support.observe(output, built, fixture, machine, 'positive',
            calls_reference=lambda supplied: prediction(supplied, symbols['gs_descriptor'])['calls'],
            data_extension=extend_expected_data, expected_user_gs=expected['hardware'][3])
        memory = Path(machine['dumps']['kernel-memory']['file']['path']).read_bytes()
        def get(name, size):
            offset = symbols[name] - symbols['__kernel_start']
            return memory[offset:offset + size]
        low = Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
        extra = Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
        loader = support.pmm_observer.parse_handoff(low, extra, get('boot_request', 32), get('boot_work', 16384), True)
        initial, claimed = support.pmm_observer.expected_user_memory(loader, symbols)
        import disk_init_usercopy_runtime_support as copy_reference
        independent_memory = copy_reference.Memory(initial, claimed, fixture['program'])
        get_calls = [row for row in fixture['program']['plan'] if (row['nr'] & 0xffffffff) == 158
                     and (row['rdi'] & 0xffffffff) in (GET_FS, GET_GS)]
        assert len(get_calls) == expected['successful_gets'] == 2
        address = get_calls[-1]['rsi']
        amount, last_plan, _ = independent_memory.copy_plan(1, address, 8)
        assert amount == 8
        work = get('system_context', 81920)
        support.compare(work[79448:79512], words(int.from_bytes(b'HKUCQ001', 'little'), 1, 1, address, 8, 0, 0, 0),
                        'last complete GET planner request')
        support.compare(work[79512:79704], last_plan, 'last independently derived GET user page plan')
        support.compare(work[79312:79448], bytes(136), 'GET preserves original private VFS request')
        at = symbols['tls_context'] - symbols['__kernel_start']
        assert 0 <= at and at + 1024 <= len(memory)
        support.compare(memory[at:at + 1024], expected['root'], 'complete independently predicted TLS root')
        cpu_text = (output / 'cpu-registers.txt').read_text()
        sampled = cpu_tls(cpu_text)
        assert sampled == dict(fs=dict(base=expected['hardware'][0], selector=expected['hardware'][2]),
                               gs=dict(base=expected['hardware'][1], selector=expected['hardware'][3]))
        assert machine['cpu']['fs'] == sampled['fs']['selector']
        assert machine['cpu']['gs'] == sampled['gs']['selector']
        assert observations['actual_native_frame_bridge_calls'] == expected['delegated']
        assert Path(fixture['image']).read_bytes() == initial_disk
        assert expected['generation'] > 1
        report.update(status='PASS', observations=observations,
            tls=dict(complete_root_bytes_compared=1024, root_sha256=sha(expected['root']),
                     final_cpu=sampled, generation=expected['generation'],
                     successful_sets=expected['successful_sets'], invalid_sets=expected['invalid_sets'],
                     successful_gets=expected['successful_gets'], complete_get_plan_bytes_compared=256,
                     delegated_syscalls=expected['delegated'], actual_segment_reads=expected['segment_reads'],
                     user_selector_changes=4, record_bytes_compared=CALLS * OBSERVATION_BYTES,
                     full_return_register_bytes_compared=CALLS * 160,
                     final_full_u64_bases_compared=True, one_consumed_authority_per_callback=True,
                     frozen_last_successful_material_preserved=True),
            disk_unchanged=True, backing_disk_bytes_compared=len(initial_disk),
            external_qmp_quit=True, guest_exit_service_used=False)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    for name, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, name, value.resolve())
    built = support.runtime.verify_runtime(args.runtime_report)
    assert built['status'] == 'BUILT' and built['runtime_qualified'] is False
    assert built['native_linked_object_count'] == built['native']['linked_object_count'] == support.runtime.profile(built).NATIVE_OBJECT_COUNT
    assert built['tls_set_syscall_number'] == 158
    assert built['tls_set_options'] == [SET_GS, SET_FS]
    assert built['tls_get_options'] == [GET_FS, GET_GS] and built['tls_get_syscall_owned_by_hia'] is True
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-tls-set-runtime.v2', status='FAIL',
        output=str(output), runtime_report=support.identity(args.runtime_report),
        runtime_image=built['executable']['image'], runtime_qualified=False,
        full_linux_acceptance='HOLD', results=[], one_runtime_image_for_all_cases=True,
        complete_linux_arch_prctl=False, GET_copyout_qualified=False, GET_copyout_observed=True,
        single_bsp_single_initial_task=True, SMP_NMI_SMI_MCE_qualified=False,
        runtime_result_oracle=False, syscall_call_limit=False,
        independent_programs_after_runtime_freeze=True)
    def save():
        support.write_json(output / 'report.json', report)
    try:
        sources = {str(path.relative_to(ROOT)): support.identity(path) for path in baseline.source_paths()}
        for name, row in sources.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        tools = {name: support.identity(executable(name)) for name in ('as', 'ld', 'objdump')}
        tools.update(python=support.identity(Path(sys.executable).resolve()),
                     qemu=support.identity(args.qemu), qemu_binary=support.identity(args.qemu_binary))
        for name in ('mke2fs', 'debugfs', 'e2fsck'):
            tools[name] = support.identity(baseline.base_fixture.executable(name))
        assert tools['qemu_binary']['sha256'] == QEMU_SHA256
        commands = []
        version = command(output, 'qemu-version', [args.qemu, '--version'], commands).decode()
        assert '10.0.13' in version
        frozen = time.monotonic_ns()
        assert frozen > built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources, tools=tools, commands=commands,
                      all_inputs_frozen_monotonic_ns=frozen)
        save()
        cases = [dict(name=board + '-' + variant + ('-readonly' if readonly else ''),
                      board=board, variant=variant, block_size=1024 if variant == 'a' else 4096,
                      readonly=readonly)
                 for board in ('pc', 'q35')
                 for variant, readonly in (('a', False), ('b', False), ('b', True))]
        for case in cases:
            result = run_case(output / case['name'], case, args, built, frozen)
            report['results'].append(result)
            save()
        baseline.verify_inputs(report)
        assert len({row['runtime_image']['sha256'] for row in report['results']}) == 1
        report.update(status='PASS', runtime_qualified=True, boots=len(cases),
            actual_syscalls=sum(row['observations']['actual_syscalls'] for row in report['results']),
            completed_returns=sum(row['observations']['completed_returns'] for row in report['results']),
            successful_sets=sum(row['tls']['successful_sets'] for row in report['results']),
            invalid_sets=sum(row['tls']['invalid_sets'] for row in report['results']),
            successful_gets=sum(row['tls']['successful_gets'] for row in report['results']),
            actual_segment_reads=sum(row['tls']['actual_segment_reads'] for row in report['results']),
            all_sources_tools_runtime_and_disks_reread=True, artifact_manifest=artifact_manifest(output))
        assert report['actual_syscalls'] == report['completed_returns'] == 6 * CALLS
        assert report['successful_gets'] == 12
        baseline.verify_inputs(report)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in
        ('status', 'runtime_qualified', 'boots', 'actual_syscalls', 'successful_sets', 'invalid_sets')}))


if __name__ == '__main__':
    main()

