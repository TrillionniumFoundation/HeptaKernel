#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify ordinary CPL3 RO/NONE enforcement through the existing fail-stop path.

Normal disk programs map three pages, protect the middle page, and attempt
one prohibited access. Expected metadata includes the six original and three
anonymous owners; actual roots are never replaced with fabricated baseline
bytes. Read-only QMP observation cannot write guest memory or registers.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import time
import re
import struct
import sys
from pathlib import Path

if not __debug__:
    raise SystemExit('Permission qualification requires assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm_observer
import disk_init_anon_observer as anon_observer
import test_disk_init_mprotect_runtime as lifecycle
import test_disk_init_runtime as runtime_tests
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable

sha, identity, words = support.sha, support.identity, support.words

PAGE, VA, MASK = 4096, 0x40200000, (1 << 64) - 1
REGISTERS = ('r15', 'r14', 'r13', 'r12', 'r11', 'r10', 'r9', 'r8',
             'rbp', 'rdi', 'rsi', 'rdx', 'rcx', 'rbx', 'rax')
CASES = (
    dict(name='write-ro', protection=1, write=True, error=7, seed=0x61,
         instruction='movq %rax,(%rdi)', opcode='488907'),
    dict(name='read-none', protection=0, write=False, error=4, seed=0x72,
         instruction='movq (%rdi),%rax', opcode='488b07'),
)
TARGET = VA + PAGE + 0x120
CHECKS_AT = support.DATA + 1024
PREFAULT_AT = support.DATA + 1120
AFTER_FAULT_AT = support.DATA + 1128
EVENT = re.compile(
    r'^\s*(\d+): v=([0-9a-f]+) e=([0-9a-f]+) i=(\d+) cpl=(\d+) '
    r'IP=([0-9a-f]+):([0-9a-f]+) pc=([0-9a-f]+) '
    r'SP=([0-9a-f]+):([0-9a-f]+)', re.I | re.M)


def request(number, address, length, protection, label):
    return dict(nr=number, rdi=address, rsi=length, rdx=protection,
                r10=0x22 if number == 9 else 0, r8=MASK if number == 9 else 0,
                r9=0, label=label, action=0)


def requests(case):
    return [request(9, 0, 3 * PAGE, 3, 'three owned pages'),
            request(10, VA + PAGE, PAGE, case['protection'], 'middle-page permission')]


def fault_registers(case):
    regs = {name: ((0xfedcba9876543210 ^ ((i + 1) * 0x0102030405060709))
                   + case['seed'] * 0x1000) & MASK
            for i, name in enumerate(REGISTERS)}
    regs['rdi'] = TARGET
    # The attempted store must differ from the already retained pattern.
    expected_word = ((case['seed'] * lifecycle.PATTERN_MULTIPLIER) & MASK) ^ TARGET
    regs['rax'] = expected_word ^ MASK
    return regs


def model(initial, claimed, case):
    """Use loader-derived free sets, not native PMM, book, PTE or reply values."""
    vm = lifecycle.VirtualMemory(initial, claimed)
    calls = requests(case)
    assert vm.call(calls[0]) == VA
    first_checks = vm.inspect(lifecycle.action(1, 0, 3, case['seed']))
    metadata_before = vm.metadata()
    physical_before = vm.frames.copy()
    contents_before = dict(vm.contents)
    assert vm.call(calls[1]) == 0
    last_checks = (vm.inspect(lifecycle.action(2, 1, 1, case['seed']))
                   if case['protection'] == 1 else [0] * 5)
    assert vm.metadata() == metadata_before and vm.frames == physical_before
    assert vm.contents == contents_before
    expected = vm.official()
    assert expected['state'][2:4] == [3, 0]
    assert expected['state'][6:8] == [3, claimed['free_after'] - 3]
    assert expected['state'][8:13] == [0, 10, 1, 1, 2]
    assert vm.allocations == 3 and vm.frees == 0
    extra = vm.frames[:3]
    assert len(set(extra)) == 3 and not any(vm.frames[3:])
    assert set(extra).isdisjoint(claimed['physical_pages'])
    permissions = [3, 1 if case['protection'] == 1 else 0, 3]
    for index, pa in enumerate(extra):
        assert expected['tables'][0][index] == pa | support.NX | 4 | 0x60 | permissions[index]
        assert expected['tables'][1][index] == pa | support.NX | 7 | 0x60
        assert len(vm.contents[pa]) == PAGE
    assert all(value == 0 for table in expected['tables'] for value in table[3:])
    assert vm.contents[extra[1]][0x120:0x128] != support.words(fault_registers(case)['rax'])
    return dict(initial=initial, claimed=claimed, vm=vm, anonymous=expected,
                anonymous_physical_pages=extra, all_physical_pages=[*claimed['physical_pages'], *extra],
                anonymous_contents={pa: vm.contents[pa] for pa in extra},
                expected_checks=[first_checks, last_checks], requests=calls,
                returned_results=[VA, 0], expected_fault_address=TARGET,
                total_retained_owners=9, original_owners=6, live_anonymous_owners=3,
                expected_generation=3, expected_publications=2,
                expected_fault_error=case['error'], expected_fault_vector=14,
                fault_registers=fault_registers(case))


def live_roots(get, symbols, low, extra, case):
    """Compare actual official metadata with nine independently modeled owners.

    get is the original read-only view of the dumped kernel image. No replacement
    metadata, monkeypatched get, fabricated claim, or changed symbol is used.
    """
    boot = get('boot_work', 16384)
    loader = pmm_observer.parse_handoff(low, extra, get('boot_request', 32), boot, True)
    initial, claimed = pmm_observer.expected_user_memory(loader, symbols)
    wanted = model(initial, claimed, case)
    for name, size in (('pmm_work', 12288), ('user_memory_work', 12288), ('pmm_metadata', 4096)):
        assert symbols['__kernel_start'] <= symbols[name] < symbols[name] + size <= symbols['__kernel_end']
    assert symbols['pmm_metadata'] == symbols['anon_context'] + 4096
    assert symbols['user_memory_work'] == symbols['paging_request'] + 64
    support.compare(get('pmm_init_state', 16), support.words(1, 0), 'original PMM init call')
    support.compare(get('user_memory_claim_state', 16), support.words(1, 0), 'original six-frame claim call')
    support.compare(get('pmm_work', 12288), initial['work'], 'complete immutable PMM source, including scratch')
    support.compare(get('user_memory_work', 12288), claimed['work'], 'complete immutable original six-frame claim')
    support.compare(get('pmm_metadata', 4096), wanted['anonymous']['metadata'], 'actual PMM image with all nine owners')
    wanted['loader'] = loader
    wanted['observation'] = anon_observer.observe(get, symbols, True, expected=wanted['anonymous'])
    return wanted


def page_tables(get, symbols, physical_pages, wanted):
    """Exact full slab and live RO/NONE walk; expectations are request-derived."""
    expected = [0] * 3072
    expected[0] = symbols['pdpt'] | 7
    expected[256] = symbols['pdpt'] | 3
    expected[512] = symbols['kernel_pd'] | 7
    expected[513] = symbols['user_pd'] | 7
    for i in range(512):
        expected[1024 + i] = (i << 21) | 0x83
    expected[1027] = symbols['copy_pt'] | 7
    expected[1536] = symbols['user_first'] | support.NX | 7
    expected[1537] = symbols['user_second'] | support.NX | 7
    expected[2047] = 0x7ff000 | support.NX | 3
    expected[2048] = symbols['user_pt'] | 7
    expected[2049] = symbols['anon_pt_a'] | 7
    expected[2560] = physical_pages[1] | 5
    expected[2562] = physical_pages[0] | support.NX | 7
    for i in range(4):
        expected[2564 + i] = physical_pages[2 + i] | support.NX | 7
    raw = get('pml4', 24576)
    actual = struct.unpack('<3072Q', raw)
    for i, (observed, target) in enumerate(zip(actual, expected, strict=True)):
        leaf = (1024 <= i < 1536 and bool(target & 128)) or 1536 <= i < 2048 or 2560 <= i < 3072
        mask = (0x60 if leaf else 0x20) if target & 1 else 0
        assert observed & ~mask == target, ('complete paging slab', i, observed, target, mask)
    names = ('pml4', 'pdpt', 'kernel_pd', 'copy_pt', 'user_pd', 'user_pt')
    tables = {symbols[name]: actual[i * 512:(i + 1) * 512] for i, name in enumerate(names)}
    tables.update(wanted['observation']['actual_table_words'])

    def translate(address):
        pointer = symbols['pml4']
        user, write, nx = True, True, False
        for level, shift in enumerate((39, 30, 21, 12)):
            entry = tables[pointer][(address >> shift) & 511]
            if not entry & 1:
                return None
            user &= bool(entry & 4)
            write &= bool(entry & 2)
            nx |= bool(entry & support.NX)
            if level == 2 and entry & 128:
                return ((entry & 0x000fffffffe00000) + (address & 0x1fffff), user, write, nx)
            pointer = entry & 0x000ffffffffff000
        return (pointer + (address & 4095), user, write, nx)

    for index, pa in enumerate(wanted['vm'].frames):
        target = wanted['anonymous']['tables'][0][index]
        for offset in (0, 4095):
            actual_mapping = translate(VA + index * PAGE + offset)
            expected_mapping = None if not target & 1 else (pa + offset, True, bool(target & 2), True)
            assert actual_mapping == expected_mapping, ('independent anonymous permission walk', index, offset)
    for index in range(5):
        for base in (support.LOADER_ALIAS, 0xffff800000000000 + support.LOADER_ALIAS):
            for offset in (0, 4095):
                assert translate(base + index * PAGE + offset) is None, 'retired loader alias retained absent'
    return dict(all3072_entries_compared=True, all1024_anonymous_entries_compared=True,
                permission_expectations_from_request_history=True,
                owned_nonpresent_is_not_released=True, no_fabricated_metadata=True,
                paging_slab_sha256=hashlib.sha256(raw).hexdigest())


def assembly(case, token):
    """Normal ring-3 input; only two supported syscalls precede the access."""
    assert token & 1
    pieces = [f'''/* Ordinary application permission check; no runtime completion service. */
.code64
.set USER_DATA,{support.DATA}
.set RESULTS,{support.DATA + support.RESULT_OFFSET}
.set COUNTER,{support.DATA + support.COUNTER_OFFSET}
.set CHECKS,{CHECKS_AT}
.set PREFAULT,{PREFAULT_AT}
.set AFTER_FAULT,{AFTER_FAULT_AT}
.section .text,"ax",@progbits
.global _start,map_syscall,map_return,protect_syscall,protect_return,fault_site,fault_after
_start:
    movw $0x3b,%ax
    movw %ax,%gs
''']

    def capture(index):
        at = support.DATA + support.RESULT_OFFSET + 160 * index
        text = ''.join(f'    movq %{name},{at + 8 * i}\n' for i, name in enumerate(REGISTERS))
        text += f'''    movq %rsp,{at + 120}
    pushfq
    popq {at + 128}
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,{at + 136}
    movw %ss,%ax
    movq %rax,{at + 144}
    movw %gs,%ax
    movq %rax,{at + 152}
    incq COUNTER
'''
        return text

    def syscall(row, prefix, index):
        regs = dict(support.raw.SEEDS, rax=row['nr'], rdi=row['rdi'], rsi=row['rsi'],
                    rdx=row['rdx'], r10=row['r10'], r8=row['r8'], r9=row['r9'],
                    rcx=0xdddd0000d0d0d0d0, r11=0x5555000050505050)
        text = ''.join(f'    movabsq ${regs[name]},%{name}\n' for name in REGISTERS)
        return text + f'    pushq $0x202\n    popfq\n{prefix}_syscall:\n    syscall\n{prefix}_return:\n' + capture(index)

    calls = requests(case)
    pieces.append(syscall(calls[0], 'map', 0))
    pattern = (case['seed'] * lifecycle.PATTERN_MULTIPLIER) & MASK
    pieces.append(f'''    movl ${VA},%esi
    movl $1536,%ecx
    xorq %r8,%r8
.Lzero:
    orq (%rsi),%r8
    addq $8,%rsi
    loop .Lzero
    movq %r8,CHECKS
    movq $1536,CHECKS+16
    movabsq ${pattern},%r12
    movl ${VA},%esi
    movl $1536,%ecx
.Lwrite:
    movq %r12,%rax
    xorq %rsi,%rax
    movq %rax,(%rsi)
    addq $8,%rsi
    loop .Lwrite
    movq $1536,CHECKS+24
    movl ${VA},%esi
    movl $1536,%ecx
    xorq %r8,%r8
.Lread:
    movq %r12,%rax
    xorq %rsi,%rax
    xorq (%rsi),%rax
    orq %rax,%r8
    addq $8,%rsi
    loop .Lread
    movq %r8,CHECKS+8
    movq $1536,CHECKS+32
''')
    pieces.append(syscall(calls[1], 'protect', 1))
    if case['protection'] == 1:
        pieces.append(f'''    movabsq ${pattern},%r12
    movl ${VA + PAGE},%esi
    movl $512,%ecx
    xorq %r8,%r8
.Lread_ro:
    movq %r12,%rax
    xorq %rsi,%rax
    xorq (%rsi),%rax
    orq %rax,%r8
    addq $8,%rsi
    loop .Lread_ro
    movq %r8,CHECKS+48
    movq $512,CHECKS+72
''')
    pieces.append(f'    movabsq ${token},%rax\n    movq %rax,PREFAULT\n    pushq $0x202\n    popfq\n')
    regs = fault_registers(case)
    pieces.append(''.join(f'    movabsq ${regs[name]},%{name}\n' for name in REGISTERS))
    pieces.append(f'''fault_site:
    {case['instruction']}
fault_after:
    movq $1,AFTER_FAULT
.Lunexpected_success:
    pause
    jmp .Lunexpected_success
.section .note.GNU-stack,"",@progbits
''')
    return ''.join(pieces)


def fault_evidence(get, at, symbols, cpu, program, hardware_text):
    """An exact expected #PF, read independently from the QEMU exception log."""
    case = program['case']
    assert (cpu['cpl'], cpu['cs'], cpu['ss'], cpu['hlt'], cpu['smm']) == (0, 0x18, 0, 1, 0)
    assert (cpu['cr2'], cpu['cr3']) == (TARGET, symbols['pml4'])
    assert (cpu['cr0'], cpu['cr4'], cpu['efer']) == (0x80010011, 0x20, 0xd01)
    assert not cpu['rfl'] & 0x600
    assert symbols['halt_forever'] <= cpu['rip'] <= symbols['halt_forever'] + 4
    regs = fault_registers(case)
    matches = list(EVENT.finditer(hardware_text))
    fatal_events = []
    irq_events = 0
    for index, match in enumerate(matches):
        if int(match.group(5)) != 3:
            continue
        vector = int(match.group(2), 16)
        if vector == 32:
            assert int(match.group(3), 16) == 0 and int(match.group(4)) == 0
            irq_events += 1
            continue
        fatal_events.append(match)
        assert (vector, int(match.group(3), 16), int(match.group(4))) == (14, case['error'], 0)
        assert tuple(int(match.group(n), 16) for n in (6, 7, 8, 9, 10)) == (
            0x43, program['fault_site'], program['fault_site'], 0x3b, support.USER_RSP)
        end = matches[index + 1].start() if index + 1 < len(matches) else len(hardware_text)
        snapshot = hardware_text[match.end():end]
        expected = dict(regs, rsp=support.USER_RSP, rip=program['fault_site'], rfl=0x202,
                        cr0=0x80010011, cr2=TARGET, cr3=symbols['pml4'], cr4=0x20)
        for name, value in expected.items():
            item = re.search(r'\b' + name + r'\s*=([0-9a-f]+)', snapshot, re.I)
            assert item and int(item.group(1), 16) == value, ('hardware fault register', name)
    assert len(fatal_events) == 1
    irq_markers = len(re.findall(r'^Servicing hardware INT=0x20\s*$', hardware_text, re.M))
    assert irq_markers == irq_events, 'IRQ0 hardware markers and CPL3 event records agree'
    frame = support.words(*(regs[name] for name in REGISTERS), 14, case['error'],
                          program['fault_site'], 0x43, 0x10202, support.USER_RSP, 0x3b)
    assert len(frame) == 176
    record = frame + support.words(TARGET, symbols['pml4'], 0x80010011, 0x20) + bytes(48)
    support.compare(get('fault_record', 256), record, 'complete independent PF record')
    rsp = symbols['fault_top'] - 176
    assert cpu['rsp'] == rsp
    support.compare(at(rsp, 176), frame, 'original normalized IST fault frame')
    for name in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15'):
        assert cpu[name] == regs[name]
    support.compare(get('stop_report_state', 16), support.words(1, 0), 'one successful native stop report')
    return dict(delivered_page_faults=1, expected_vector=14, expected_error=case['error'],
                expected_cr2=TARGET, raw_record_bytes_compared=256, ist_bytes_compared=176,
                independent_hardware_exception=True, separately_counted_irq_events=irq_events,
                separate_hardware_irq_markers=irq_markers,
                fault_recovery_qualified=False, syscall_restart_qualified=False)


def user_program(output, frozen, case, ordinal):
    assert time.monotonic_ns() > frozen
    output.mkdir()
    token = secrets.randbits(64) | 1
    source, obj, linked = output / 'user.S', output / 'user.o', output / 'user-linked.elf'
    source.write_text(assembly(case, token))
    commands = []
    fixture_tools.command(output, 'assemble-user', ['as', '--64', '-o', obj, source], commands)
    entry_offset = 0x100 + ordinal * 0x40
    entry = support.CODE + entry_offset
    fixture_tools.command(output, 'link-user', ['ld', '-nostdlib', '-z', 'noexecstack',
        '-Ttext=' + hex(entry), '--entry=_start', '-o', linked, obj], commands)
    fixture_tools.command(output, 'disassemble-user', ['objdump', '-dr', linked], commands)
    parsed = support.elf(linked.read_bytes())
    code = parsed['sections']['.text']['data']
    symbols = {name: parsed['symbols'][name]['value'] for name in
        ('_start', 'map_syscall', 'map_return', 'protect_syscall', 'protect_return', 'fault_site', 'fault_after')}
    assert symbols['_start'] == entry and entry_offset + len(code) <= PAGE
    for prefix in ('map', 'protect'):
        assert code[symbols[prefix + '_syscall'] - entry:symbols[prefix + '_return'] - entry] == b'\x0f\x05'
    assert code[symbols['fault_site'] - entry:symbols['fault_after'] - entry] == bytes.fromhex(case['opcode'])
    image = bytearray(4352)
    image[:16] = b'\x7fELF\x02\x01\x01' + bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH', image, 16, 2, 62, 1, entry, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    struct.pack_into('<IIQQQQQQ', image, 64, 1, 5, 0, support.CODE, support.CODE,
                     entry_offset + len(code), PAGE, PAGE)
    struct.pack_into('<IIQQQQQQ', image, 120, 1, 6, PAGE, support.DATA, support.DATA,
                     256, support.DATA_BYTES, PAGE)
    image[entry_offset:entry_offset + len(code)] = code
    image[PAGE:] = secrets.token_bytes(256)
    assert support.disk.elf_oracle.reference(bytes(image)) == 0
    path = output / 'init.elf'
    path.write_bytes(image)
    result = dict(path=str(path), bytes=len(image), sha256=sha(image), case=case,
        entry=entry, entry_offset=entry_offset, symbols=symbols, fault_site=symbols['fault_site'],
        expected_fault_address=TARGET, expected_fault_error=case['error'], fault_registers=fault_registers(case),
        token=token, actual_syscall_goal=2, plan=requests(case), initial_rsp=support.USER_RSP,
        source=identity(source), object=identity(obj), linked=identity(linked), commands=commands,
        code_bytes=len(code), code_file_bytes=entry_offset + len(code), code_sha256=sha(code),
        data_sha256=sha(image[PAGE:]), initial_rflags=0x202, expected_saved_rflags=0x10202,
        created_monotonic_ns=time.monotonic_ns(), frozen_monotonic_ns=frozen,
        completion='ordinary page fault; existing native fail-stop; external QMP read and quit',
        expected_live_anonymous_owners=3, expected_total_retained_owners=9,
        failure_marker_address=AFTER_FAULT_AT, prefault_token_address=PREFAULT_AT,
        live_guest_memory_or_register_mutation=False)
    support.write_json(output / 'program.json', result)
    return result


def expected_calls(program, wanted):
    assert tuple(support.raw.RAW_ORDER) == REGISTERS
    rows = []
    for index, row in enumerate(program['plan']):
        rip = program['symbols'][('map' if index == 0 else 'protect') + '_return']
        regs = dict(support.raw.SEEDS, rax=row['nr'], rdi=row['rdi'], rsi=row['rsi'], rdx=row['rdx'],
                    r10=row['r10'], r8=row['r8'], r9=row['r9'], rcx=rip, r11=0x202, rsp=support.USER_RSP)
        before = words(*(regs[name] for name in REGISTERS), rip, 0x43, 0x202, support.USER_RSP, 0x3b)
        saved = words(*(regs[name] for name in support.raw.SAVED_ORDER))
        value = wanted['returned_results'][index]
        returned = dict(regs, rax=value)
        capture = words(*(returned[name] for name in REGISTERS), support.USER_RSP, 0x202, 0x43, 0x3b, 0x3b)
        assert len(before) == len(capture) == 160 and len(saved) == 128
        rows.append(dict(index=index, number=row['nr'], result=value, saved=saved, registers=capture,
                         frame=before[:112] + words(value) + before[120:]))
    return rows


def dump_live_frames(monitor, machine, symbols, output, case):
    """Read independently predicted pages; validate actual ownership afterward.

    The shared runner already retained the original kernel, low and extra
    dumps. Prediction uses immutable loader data only, so useful physical
    evidence is retained even if subsequent ownership validation fails.
    """
    memory = Path(machine['dumps']['kernel-memory']['file']['path']).read_bytes()
    start = symbols['__kernel_start']
    def get(name, size):
        offset = symbols[name] - start
        assert 0 <= offset and offset + size <= len(memory)
        return memory[offset:offset + size]
    low = Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra = Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    loader = pmm_observer.parse_handoff(low, extra, get('boot_request', 32), get('boot_work', 16384), True)
    initial, claimed = pmm_observer.expected_user_memory(loader, symbols)
    wanted = model(initial, claimed, case)
    pairs = [('allocated-user-' + name, pa) for name, pa in zip(support.USER_FRAME_NAMES, claimed['physical_pages'], strict=True)]
    pairs += [('owned-anonymous-' + str(i), pa) for i, pa in enumerate(wanted['anonymous_physical_pages'])]
    assert len(pairs) == len({pa for _, pa in pairs}) == 9
    for name, address in pairs:
        machine['dumps'][name] = monitor.dump(address, PAGE, Path(output) / (name + '.bin'))
    machine['user_memory_dump_prediction'] = dict(
        physical_pages=claimed['physical_pages'], anonymous_physical_pages=wanted['anonymous_physical_pages'],
        bytes=9 * PAGE, retained_owner_count=9, from_actual_loader_records_and_independent_history=True,
        from_native_claim_receipt=False, from_native_official_metadata=False,
        from_native_book_or_page_tables=False, immutable_symbols_retained=True)
    support.write_json(Path(output) / 'memory-prediction.json', dict(
        **machine['user_memory_dump_prediction'], loader_rows=loader['rows'], loader_modules=loader['modules'],
        initial_metadata_sha256=sha(initial['metadata']), claim_metadata_sha256=sha(claimed['metadata']),
        expected_live_metadata_sha256=sha(wanted['anonymous']['metadata'])))


def descriptors(get, symbols):
    """Original descriptor policy, with the separately checked nonempty PF record."""
    targets = [symbols['native_disk_init_irq_user'] if i == 32 else symbols['trap_' + str(i)] for i in range(256)]
    request = words(2, symbols['__kernel_start'], symbols['__kernel_end'], symbols['gdt'],
                    symbols['idt'], symbols['tss'], symbols['fault_stack'], symbols['fault_top'],
                    symbols['irq_stack'], symbols['irq_top'], *targets)
    support.compare(get('descriptor_request', 2128), request, 'complete original descriptor request')
    support.compare(get('descriptor_state', 16), words(1, 0), 'native descriptor publication')
    tss = bytearray(104)
    struct.pack_into('<Q', tss, 4, symbols['irq_top'])
    struct.pack_into('<Q', tss, 36, symbols['fault_top'])
    struct.pack_into('<H', tss, 102, 104)
    support.compare(get('tss', 104), tss, 'complete TSS and private fault IST1')
    gdt = [0, 0x00af9a000000ffff, 0x00cf92000000ffff, 0x00af9a000000ffff,
           0, 0, 0, 0x00cff2000000ffff, 0x00affa000000ffff]
    base = symbols['tss']
    gdt[4] = 103 | (base & 0xffffff) << 16 | 0x8b << 40 | ((base >> 24) & 255) << 56
    gdt[5] = base >> 32
    observed = list(struct.unpack('<9Q', get('gdt', 72)))
    for i in (1, 2, 3, 7, 8):
        observed[i] &= ~(1 << 40)
    support.compare(words(*observed), words(*gdt), 'GDT with scoped hardware accessed bits; exact busy TSS')
    idt = b''.join(struct.pack('<HHBBHII', address & 65535, 0x18, 0 if index == 32 else 1, 0x8e,
                              (address >> 16) & 65535, address >> 32, 0)
                   for index, address in enumerate(targets))
    support.compare(get('idt', 4096), idt, 'all 256 gates including real vector-14 IST1')
    return dict(all256_gates_checked=True, request_bytes_compared=2128,
                complete_table_bytes_compared=4272, page_fault_vector=14, page_fault_ist=1,
                no_new_gate_or_recovery_machinery=True, fault_record_checked_separately=True)


def observe(output, built, fixture, machine):
    symbols = built['physical_binding']['symbols']
    start = symbols['__kernel_start']
    memory = Path(machine['dumps']['kernel-memory']['file']['path']).read_bytes()
    for row in machine['dumps'].values():
        payload = Path(row['file']['path']).read_bytes()
        assert len(payload) == row['bytes'] and sha(payload) == row['file']['sha256']
    def at(address, size):
        assert start <= address and address + size <= start + len(memory)
        return memory[address - start:address - start + size]
    def get(name, size):
        return at(symbols[name], size)
    def external(name, address, size):
        row = machine['dumps'][name]
        payload = Path(row['file']['path']).read_bytes()
        offset = address - row['address']
        assert 0 <= offset and offset + size <= len(payload)
        return payload[offset:offset + size]
    program, cpu = fixture['program'], machine['cpu']
    case = program['case']
    assert machine['stopped_reason'] == 'runtime-fail-stop' and machine['returncode'] == 0
    image = Path(program['path']).read_bytes()
    assert len(image) == program['bytes'] == 4352 and sha(image) == program['sha256']
    low = Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra = Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    handoff = support.handoff(low, extra, get('boot_request', 32), get('boot_work', 16384))
    assert handoff['result'] == 0 and not handoff['modules']
    wanted = live_roots(get, symbols, low, extra, case)
    claimed, anonymous = wanted['claimed'], wanted['observation']
    rows = expected_calls(program, wanted)
    last = rows[-1]
    mapping = page_tables(get, symbols, claimed['physical_pages'], wanted)
    paging_request = words(3, symbols['__kernel_start'], symbols['__kernel_end'], symbols['pml4'],
                           0, 0, 0, symbols['user_first']) + claimed['receipt']
    support.compare(get('paging_request', 320), paging_request, 'complete original paging request and independently derived claim')
    support.compare(get('paging_receipt', 32), words(1, symbols['pml4'], 17, 1), 'complete original paging receipt')
    hardware_text = (output / 'hardware.log').read_bytes().decode('utf-8')
    fault = fault_evidence(get, at, symbols, cpu, program, hardware_text)

    packed_status = (14 << 32) | case['error']
    diagnostic = [0] * 32
    diagnostic[0] = int.from_bytes(b'HDKINIT1', 'little')
    diagnostic[1], diagnostic[2], diagnostic[3] = 1, 15, packed_status
    diagnostic[4] = diagnostic[5] = 2
    diagnostic[6] = diagnostic[7] = 1
    diagnostic[8], diagnostic[9] = 2, 1
    diagnostic[10] = diagnostic[11] = 5
    diagnostic[12] = diagnostic[13] = 1
    diagnostic[14], diagnostic[15] = last['result'], 1
    diagnostic[16] = diagnostic[18] = 1
    diagnostic[20], diagnostic[21], diagnostic[22] = len(image), program['entry'], support.USER_RSP
    diagnostic[23] = symbols['syscall_top'] - 224
    diagnostic[24] = diagnostic[25] = symbols['syscall_top'] - 160
    diagnostic[26], diagnostic[29], diagnostic[30] = 5, symbols['boot_top'], 1
    support.compare(get('runtime_state', 256), words(*diagnostic), 'complete two-syscall then page-fault diagnostics')
    support.compare(get('saved', 128), last['saved'], 'last complete saved syscall packet')
    support.compare(get('adapter_request', 16), words(1, 0), 'last complete syscall return adapter request')
    support.compare(get('captured_frame', 8), words(symbols['syscall_top'] - 160), 'last real syscall frame pointer')
    support.compare(at(symbols['syscall_top'] - 160, 160), last['frame'], 'last complete returned native syscall frame')
    support.compare(get('process_state', 32), bytes(32), 'no exit or replacement of the process')
    support.compare(get('user_first', 8192), bytes(8192), 'untouched fixed user-copy window and neighbour')
    contents = [Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin', '/vfs/beta.bin')]
    resident = (support.host.namespace() + bytes(224 + 4192)
                + support.host.canonical(support.host.imported_model(*contents))
                + last['saved'] + words(1, 0) + bytes(32))
    assert len(resident) == 13712
    support.compare(get('frame_bridge_context', 13712), resident, 'complete retained VFS and real frame adapter context')

    data = bytearray(support.DATA_BYTES)
    data[:256] = image[PAGE:]
    for row in rows:
        offset = support.RESULT_OFFSET + 160 * row['index']
        data[offset:offset + 160] = row['registers']
    for index, checks in enumerate(wanted['expected_checks']):
        offset = CHECKS_AT - support.DATA + 40 * index
        data[offset:offset + 40] = words(*checks)
    struct.pack_into('<Q', data, support.COUNTER_OFFSET, 2)
    struct.pack_into('<Q', data, PREFAULT_AT - support.DATA, program['token'])
    # AFTER_FAULT and DONE remain zero. Any successful forbidden access fails
    # this complete comparison and cannot satisfy the fail-stop predicate.
    stack = bytearray(support.expected_stack(program['entry']))
    struct.pack_into('<Q', stack, support.USER_RSP - support.STACK - 8, 0x202)
    initial_frames = support.observe_allocated_user_memory(machine,
        dict(physical_pages=claimed['physical_pages']), expected_stack=stack,
        expected_code=image[:PAGE], expected_data=data)
    anonymous_frames = []
    for index, pa in enumerate(wanted['anonymous_physical_pages']):
        row = machine['dumps']['owned-anonymous-' + str(index)]
        assert row['address'] == pa and row['bytes'] == PAGE
        payload = Path(row['file']['path']).read_bytes()
        support.compare(payload, wanted['anonymous_contents'][pa], 'complete retained anonymous pattern ' + str(index))
        anonymous_frames.append(dict(index=index, physical=pa, bytes_compared=PAGE,
                                     sha256=sha(payload), independently_predicted=True))
    assert machine['user_memory_dump_prediction']['physical_pages'] == claimed['physical_pages']
    assert machine['user_memory_dump_prediction']['anonymous_physical_pages'] == wanted['anonymous_physical_pages']

    fault_rsp = symbols['fault_top'] - 176
    assert symbols['fault_top'] - symbols['fault_stack'] == 16384
    wrapper_rsp = (fault_rsp - 8) & ~15
    support.compare(at(fault_rsp - 8, 8), words(fault_registers(case)['r12']), 'wrapper saved original R12')
    support.compare(at(wrapper_rsp - 8, 8), words(symbols['stop_report_call_return']), 'aligned native stop-reporter return address')
    support.compare(get('fault_stack', 8192), bytes(8192), 'unused lower half of private fault stack')
    descriptor_tables = descriptors(get, symbols)
    activation = support.observe_activation(get, symbols, cpu)
    retirement = support.observe_loader_alias_retire(get, symbols, cpu, calls=1, retired=True)
    reload = support.observe_cr3_reload(get, symbols, True, cpu)
    pic = support.observe_pic_mask(get, symbols, True, machine)
    timer = support.observe_timer(get, symbols, True, cpu=cpu)
    assert timer['ticks'] == fault['separately_counted_irq_events'], 'actual IRQ events reconcile with retained timer count'
    stop = support.observe_stop_report(get, True)
    user_context = support.observe_user_context(get, symbols, program, True)
    elf_pages = support.observe_elf_pages(get, program, True)
    support.compare(get('load_scratch', 64), bytes(64), 'native ELF scratch')
    support.compare(get('plan_status', 40), bytes(40), 'all five native ELF plan results')
    support.compare(get('fill_status', 40), bytes(40), 'all five native ELF fill results')
    plans = words(0, program['code_file_bytes'], PAGE, 0, 0) + b''.join(
        words(PAGE, 256, support.DATA_BYTES, 0, i) for i in range(4))
    support.compare(get('load_plans', 200), plans, 'all five native ELF plans')
    support.compare(get('load_reply', 32), words(program['entry'], 64, 56, 2), 'native ELF admission metadata')
    support.compare(get('fill_receipts', 80), (b'\xa5' + bytes(15)) * 5, 'all native ELF fill receipts')
    support.compare(get('elf_envelope', support.ELF_MAX + 40),
        plans[-40:] + image + bytes(support.ELF_MAX - len(image)), 'whole retained ELF envelope')
    support.compare(get('file_stat', 48), words(*fixture['metadata']['/bin/init']), 'disk init stat')

    runtime_image = Path(built['executable']['image']['path']).read_bytes()
    readonly_bytes = 0
    for segment in support.elf(runtime_image)['segments']:
        if segment['type'] == 1 and segment['flags'] == 5:
            support.compare(at(segment['physical'], segment['file_bytes']),
                runtime_image[segment['offset']:segment['offset'] + segment['file_bytes']], 'complete immutable native load bytes')
            readonly_bytes += segment['file_bytes']
    disk = Path(fixture['image']).read_bytes()
    support.compare(external('snapshot-reservation', support.IMAGE, support.IMAGE_BYTES), disk, 'complete disk snapshot')
    device = dict(zip(support.disk.block.CONTEXT_FIELDS,
        struct.unpack('<32Q', external('context-reservation', support.CTX, 256))))
    assert device['submissions'] == device['completions'] == 8192
    assert device['phase'] == 1 and device['queue_pfn'] == support.DMA >> 12
    assert device['failure_code'] == 0 and device['last_result'] == 1
    assert device['request_sector'] == 8191 and device['device_status'] == 7
    support.disk.block.dma_expected(external('dma-reservation', support.DMA, 0x9000),
        dict(ordinal=8192, operation=1, sector=8191, payload=disk[-512:]), [513] * 1024, dma_base=support.DMA)
    message = f'disk-init stop phase=0x{15:016x} status=0x{packed_status:016x}\n'
    assert (output / 'debug.log').read_bytes() == message.encode('ascii') and len(message) == 66

    support.write_json(output / 'expected-calls.json', [dict(index=row['index'], number=row['number'],
        result=row['result'], registers_hex=row['registers'].hex(), saved_hex=row['saved'].hex(),
        raw_frame_hex=row['frame'].hex()) for row in rows])
    support.write_json(output / 'expected-vm.json', dict(
        actual_loader_rows=wanted['loader']['rows'], actual_loader_modules=wanted['loader']['modules'],
        initial_physical_frames=claimed['physical_pages'], anonymous_physical_frames=wanted['anonymous_physical_pages'],
        state=wanted['anonymous']['state'], book=wanted['anonymous']['book'], tables=wanted['anonymous']['tables'],
        metadata_hex=wanted['anonymous']['metadata'].hex(), transactions=wanted['vm'].history))
    result = dict(status='PASS', actual_syscalls=2, completed_returns=2, mmap_calls=1, mprotect_calls=1,
        delivered_page_faults=1, fault_vector=14, fault_error=case['error'], fault_address=TARGET,
        fault_instruction_address=program['fault_site'], packed_status=packed_status,
        native_stop_report_calls=1, exact_debug_bytes_compared=66,
        returned_register_bytes_compared=320, raw_fault_record_bytes_compared=256,
        normalized_ist_frame_bytes_compared=176, runtime_state_bytes_compared=256,
        final_vm_publication_bytes_compared=128 + 544 + 4096 + 8192,
        original_pool_and_claim_bytes_compared=24576, original_call_state_bytes_compared=32,
        initial_user_frame_bytes_compared=24576, anonymous_frame_bytes_compared=12288,
        complete_paging_slab_bytes_compared=24576, complete_vfs_context_bytes_compared=13712,
        immutable_native_bytes_compared=readonly_bytes, disk_snapshot_bytes_compared=support.IMAGE_BYTES,
        live_anonymous_owners=3, original_initial_owners=6, total_retained_owners=9,
        anonymous_allocations_model=3, anonymous_frees_model=0, protection_transactions_model=1,
        predicted_publications=2, active_owner_state_independently_compared=True,
        full_zero_pages_checked=3, full_pattern_pages_written=3,
        full_pattern_pages_read=4 if case['protection'] == 1 else 3,
        exact_zero_qwords_read=1536, exact_pattern_qwords_read=2048 if case['protection'] == 1 else 1536,
        forbidden_memory_instruction_completed=False, after_fault_marker_zero=True,
        physical_patterns_retained_after_fault=True, initial_six_frames_retained=True,
        prefault_token_and_both_full_return_records_compared=True,
        no_fabricated_pmm_metadata_or_symbols=True, physical_dump_prediction_from_immutable_loader_inputs=True,
        protection_expectations_from_independent_request_history=True,
        private_vm_scratch_compared=False, intermediate_publication_roots_observed=False,
        user_program_is_normal_disk_input=True, live_guest_memory_modified=False,
        privilege_or_memory_modified_by_monitor=False, permission_fault_recovery_qualified=False,
        general_faultable_usercopy_qualified=False, signal_delivery_qualified=False,
        nested_exceptions_qualified=False, full_linux_acceptance='HOLD',
        fault=fault, memory_admission=handoff, anonymous=anonymous, physical_mapping=mapping,
        initial_user_frames=initial_frames, anonymous_frames=anonymous_frames,
        native_user_context=user_context, native_elf_pages=elf_pages, descriptor_tables=descriptor_tables,
        native_activation=activation, native_loader_alias_retire=retirement, native_cr3_reload=reload,
        native_pic_mask=pic, native_timer=timer, native_stop_report=stop,
        separately_observed_irq_events=fault['separately_counted_irq_events'])
    support.write_json(output / 'observations.json', result)
    return result


def run_case(output, board, case, ordinal, args, built, frozen):
    output.mkdir()
    result = dict(status='FAIL', board=board, case=case, runtime_image=built['executable']['image'])
    def save():
        support.write_json(output / 'report.json', result)
    try:
        program = user_program(output / 'program', frozen, case, ordinal)
        fixture = support.make_disk(output / 'disk', program, 1024 if board == 'pc' else 4096, frozen)
        before = Path(fixture['image']).read_bytes()
        result.update(program=program, fixture=fixture, disk_before_sha256=sha(before),
                      program_created_after_input_freeze=True)
        save()
        def dump(monitor, machine, symbols, directory):
            return dump_live_frames(monitor, machine, symbols, directory, case)
        machine = support.run_machine(output, board, 64, args.qemu, built, fixture,
                                      timeout=180, readonly=True, frame_dumper=dump)
        result['machine'] = machine
        save()
        observations = observe(output, built, fixture, machine)
        support.compare(Path(fixture['image']).read_bytes(), before, 'complete unchanged backing disk')
        assert identity(program['path']) == dict(path=program['path'], bytes=program['bytes'], sha256=program['sha256'])
        for name in ('source', 'object', 'linked'):
            assert identity(program[name]['path']) == program[name]
        result.update(status='PASS', observations=observations, disk_unchanged=True,
            backing_disk_bytes_compared=len(before), disk_after_sha256=sha(before),
            external_readonly_observation=True, external_qmp_quit=True,
            guest_memory_or_register_mutation=False)
    except BaseException as error:
        result['error'] = repr(error)
        raise
    finally:
        save()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    for name, value in vars(args).items():
        setattr(args, name, value.resolve())
    built = support.runtime.verify_runtime(args.runtime_report)
    assert built['status'] == 'BUILT' and built['runtime_qualified'] is False
    assert built['native']['linked_object_count']==support.runtime.profile(built).NATIVE_OBJECT_COUNT and built['native_anonymous_binding']
    assert built['native']['preserved_vm_runtime_native']['linked_object_count']==64
    assert built['native']['vm_frame']['binding']['contract']['vm_numbers'] == [9, 10, 11]
    assert built['stop_report_owned_by_hia'] and not built['stop_formatting_in_assembly']
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-mprotect-fault-qualification.v1', status='FAIL',
        output=str(output), runtime_report=identity(args.runtime_report),
        runtime_image=built['executable']['image'], runtime_qualified=False,
        bounded_ro_none_hardware_enforcement_qualified=False,
        active_nine_owner_snapshot_qualified=False, one_unchanged_runtime_image=True,
        source_inputs={}, tools={}, results=[], full_linux_acceptance='HOLD',
        user_program_is_normal_disk_input=True, readonly_media=True,
        external_readonly_qmp_observation=True, live_guest_memory_modified=False,
        live_guest_registers_modified=False, privileged_host_executions=0,
        runtime_test_oracle=False, runtime_syscall_quota=False,
        fabricated_pmm_metadata_or_symbols=False, permission_fault_recovery_qualified=False,
        signal_delivery_qualified=False, syscall_restart_qualified=False,
        general_faultable_usercopy_qualified=False, nested_exceptions_qualified=False,
        scheduler_or_smp_qualified=False, general_dynamic_vm_qualified=False)
    def save():
        support.write_json(output / 'report.json', report)
    try:
        sources = {str(path.relative_to(ROOT)): identity(path) for path in runtime_tests.source_paths()}
        assert str(Path(__file__).resolve().relative_to(ROOT)) in sources
        for name, row in sources.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            payload = (ROOT / name).read_bytes()
            assert sha(payload) == row['sha256']
            target.write_bytes(payload)
        tools = {name: identity(executable(name)) for name in ('as', 'ld', 'objdump')}
        tools.update(python=identity(Path(sys.executable).resolve()), qemu=identity(args.qemu),
                     qemu_binary=identity(args.qemu_binary))
        for name in ('mke2fs', 'debugfs', 'e2fsck'):
            tools[name] = identity(fixture_tools.executable(name))
        assert tools['qemu_binary']['sha256'] == QEMU_SHA256
        commands = []
        version = command(output, 'qemu-version', [args.qemu, '--version'], commands).decode()
        assert '10.0.13' in version
        frozen = time.monotonic_ns()
        assert frozen > built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources, tools=tools, commands=commands,
            all_inputs_frozen_monotonic_ns=frozen, program_generation_after_runtime_and_observer_freeze=True)
        support.write_json(output / 'runtime-build-reference.json', dict(report=report['runtime_report'],
            image=report['runtime_image'], manifest=built['artifact_manifest'],
            external_native_artifacts_must_accompany_capsule=True))
        save()
        for ordinal, (board, case) in enumerate((board, case) for board in ('pc', 'q35') for case in CASES):
            report['results'].append(run_case(output / (board + '-' + case['name']),
                board, case, ordinal, args, built, frozen))
            save()
        runtime_tests.verify_inputs(report)
        observations = [row['observations'] for row in report['results']]
        assert len(observations) == 4 and all(row['status'] == 'PASS' for row in report['results'])
        assert {(row['board'], row['case']['name']) for row in report['results']} == {
            (board, case['name']) for board in ('pc', 'q35') for case in CASES}
        assert len({row['runtime_image']['sha256'] for row in report['results']}) == 1
        count_names = ('actual_syscalls', 'completed_returns', 'mmap_calls', 'mprotect_calls',
            'delivered_page_faults', 'native_stop_report_calls', 'exact_debug_bytes_compared',
            'returned_register_bytes_compared', 'raw_fault_record_bytes_compared', 'normalized_ist_frame_bytes_compared',
            'runtime_state_bytes_compared', 'final_vm_publication_bytes_compared',
            'original_pool_and_claim_bytes_compared', 'original_call_state_bytes_compared',
            'initial_user_frame_bytes_compared', 'anonymous_frame_bytes_compared',
            'complete_paging_slab_bytes_compared', 'complete_vfs_context_bytes_compared',
            'anonymous_allocations_model', 'anonymous_frees_model', 'protection_transactions_model',
            'predicted_publications', 'full_zero_pages_checked', 'full_pattern_pages_written',
            'full_pattern_pages_read', 'exact_zero_qwords_read', 'exact_pattern_qwords_read',
            'separately_observed_irq_events')
        totals = {name: sum(row[name] for row in observations) for name in count_names}
        assert totals['actual_syscalls'] == totals['completed_returns'] == 8
        assert totals['delivered_page_faults'] == totals['native_stop_report_calls'] == 4
        assert {row['fault_error'] for row in observations} == {4, 7}
        report.update(status='PASS', runtime_qualified=True,
            bounded_ro_none_hardware_enforcement_qualified=True, active_nine_owner_snapshot_qualified=True,
            actual_guest_executions=4, **totals, retained_owners_per_guest=9,
            initial_owners_per_guest=6, live_anonymous_owners_per_guest=3,
            all_actual_metadata_bytes_compared_without_replacement=True,
            all_live_anonymous_contents_retained=True, all_sources_tools_runtime_and_disk_inputs_reread=True,
            artifact_manifest=artifact_manifest(output))
        runtime_tests.verify_inputs(report)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({name: report[name] for name in ('status', 'actual_guest_executions',
        'actual_syscalls', 'completed_returns', 'delivered_page_faults',
        'bounded_ro_none_hardware_enforcement_qualified', 'active_nine_owner_snapshot_qualified',
        'permission_fault_recovery_qualified', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()

