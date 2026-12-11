#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe real supervisor HIA copies and exact-site #PF recovery on PC/Q35.

The assembly guest is a bootstrap and independent observer. User load/store,
partial-prefix determination, fault admission and IRET all execute the same
qualified native HIA object's bytes. This is a bounded single-BSP transport;
it does not claim arbitrary process ownership or Linux syscall integration.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]
from test_guest_native_syscall_setup import bind, compile_object, run, sha, text_section
from test_x86_pf_user import events, REGISTERS

FIXTURE = ROOT / 'tests/fixtures/x86_usercopy.S'
LINKER = ROOT / 'tests/fixtures/x86_usercopy.ld'
SOURCE = ROOT / 'src/x86_native_usercopy.hepta'
USER = 0x600000
U64 = (1 << 64) - 1
GUARD = 0x1111222233334444
CANARIES = {0: 0x1515151515151515, 1: 0x1414141414141414,
            2: 0x1313131313131313, 3: 0x1212121212121212,
            8: 0xbebebebebebebebe, 13: 0xbcbcbcbcbcbcbcbc}


def cases():
    result = {}
    for direction, label in ((0, 'from'), (1, 'to')):
        for suffix, offset, count, second, copied, error in (
            ('resident', 128, 64, 0, 64, None),
            ('whole-page', 0, 4096, 0, 4096, None),
            ('zero-missing', 4096, 0, 0, 0, None),
            ('first-missing', 4096, 64, 0, 0, 2 * direction),
            ('cross-missing', 4079, 64, 0, 17, 2 * direction),
            ('cross-resident', 4079, 64, 7, 64, None),
            ('last-byte', 4095, 2, 0, 1, 2 * direction),
            ('eight-byte-prefix', 4088, 16, 0, 8, 2 * direction),
            ('sixteen-byte-prefix', 4080, 32, 0, 16, 2 * direction),
        ):
            result[label + '-' + suffix] = dict(
                defines=dict(UC_DIRECTION=direction, UC_OFFSET=offset,
                             UC_COUNT=count, UC_SECOND_PTE=second),
                result=copied, prefix=copied, error=error)
    result['to-cross-readonly'] = dict(defines=dict(UC_DIRECTION=1, UC_OFFSET=4079,
        UC_COUNT=64, UC_SECOND_PTE=5), result=17, prefix=17, error=3)
    result['from-cross-readonly'] = dict(defines=dict(UC_DIRECTION=0, UC_OFFSET=4079,
        UC_COUNT=64, UC_SECOND_PTE=5), result=64, prefix=64, error=None)
    for name, defines, value in (
        ('count-bound', dict(UC_COUNT=4097), -22),
        ('direction-bound', dict(UC_DIRECTION=3), -22),
        ('user-below-window', dict(UC_USER_NUMERIC=USER-1), -14),
        ('user-after-window', dict(UC_USER_NUMERIC=USER+8192), -14),
        ('user-noncanonical', dict(UC_USER_NUMERIC=1 << 47), -14),
        ('user-add-overflow', dict(UC_USER_NUMERIC=U64-7), -14),
        ('kernel-user-alias', dict(UC_KERNEL_ALIAS=1), -22),
        ('zero-inaccessible', dict(UC_USER_NUMERIC=U64, UC_KERNEL_BAD=1, UC_COUNT=0), 0),
    ):
        result[name] = dict(defines=defines, result=value, prefix=0, error=None)
    for direction, label in ((0, 'from'), (1, 'to')):
        result[label + '-df-unaligned-stack'] = dict(
            defines=dict(UC_DIRECTION=direction, UC_OFFSET=4088, UC_COUNT=16,
                         UC_DF_SET=1, UC_STACK_SKEW=3),
            result=8, prefix=8, error=2 * direction)
        result[label + '-recover-then-resident'] = dict(
            defines=dict(UC_DIRECTION=direction, UC_OFFSET=4088, UC_COUNT=16,
                         UC_RETRY=1), result=8, prefix=8, error=2 * direction)
    result['unrelated-kernel-fault'] = dict(defines=dict(UC_UNRELATED=1),
        refusal=True, prefix=0, error=0, fault_site='unrelated_fault', cr2=0x80000000,
        guard='pf-cr2')
    result['unrelated-user-copy-site'] = dict(defines=dict(UC_UNRELATED_USER=1, UC_OFFSET=4096),
        refusal=True, prefix=0, error=0, fault_site='unrelated_user_fault', cr2=USER+4096,
        guard='pf-to-site')
    result['kernel-destination-fault'] = dict(defines=dict(UC_KERNEL_BAD=1),
        refusal=True, prefix=0, error=2, fault_site='from_store', cr2=0x80000000,
        guard='pf-cr2')
    result['kernel-source-fault'] = dict(defines=dict(UC_KERNEL_BAD=1, UC_DIRECTION=1),
        refusal=True, prefix=0, error=0, fault_site='to_load', cr2=0x80000000,
        guard='pf-cr2')
    result['live-if-refusal'] = dict(defines=dict(UC_IF_ENABLED=1),
        refusal=True, prefix=0, error=None, guard='copy-flags')
    return result


def disassemble(path):
    text = run('objdump', '-d', '--no-show-raw-insn', path).decode()
    rows = []
    for line in text.splitlines():
        match = re.fullmatch(r'\s*([0-9a-f]+):\s+(\S+)(?:\s+(.*?))?\s*', line)
        if match:
            rows.append(dict(address=int(match[1], 16), mnemonic=match[2],
                             operand=(match[3] or '').split(' #', 1)[0].strip(), line=line))
    return text, rows


def native_shape(subject):
    """Identify copy fault sites from independent GNU disassembly, not offsets
    supplied by the implementation. These register roles are the raw ABI."""
    text, rows = disassemble(subject['object'])
    entry = subject['entry_offset']
    rows = [row for row in rows if row['address'] >= entry]
    wanted = {
        'from_load': { '(%rdi),%al', '(%rdi),%eax', '(%rdi),%rax'},
        'from_store': {'%al,(%rsi)'},
        'to_load': {'(%rsi),%al', '(%rsi),%eax', '(%rsi),%rax'},
        'to_store': {'%al,(%rdi)'},
    }
    answer = {}
    for name, operands in wanted.items():
        matches = [row for row in rows if row['mnemonic'].startswith('mov') and
                   row['operand'] in operands]
        assert len(matches) == 1, (name, matches)
        answer[name] = matches[0]['address'] - entry
    answer['guards'] = [row['address'] - entry for row in rows if row['mnemonic'] == 'ud2']
    assert len(answer['guards']) >= 4
    returns = [row for row in rows if row['mnemonic'] in ('iretq', 'iret')]
    assert len(returns) == 1
    assert not any(row['mnemonic'] == 'swapgs' for row in rows)
    answer.update(native_iret_count=1, native_swapgs_count=0,
                  disassembly_sha256=sha(text.encode()))
    return answer


def build(directory, case, subject):
    directory.mkdir(parents=True, exist_ok=False)
    obj, elf, image = (directory / name for name in ('observer.o', 'guest.elf', 'guest32.elf'))
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie',
        *(f'-D{key}={value:#x}' for key, value in case['defines'].items()),
        FIXTURE, '-o', obj)
    assembly = run('objdump', '-d', obj).decode()
    (directory / 'observer.disassembly').write_text(assembly)
    assert not re.search(r'\b(?:swapgs|iretq?|iretl|sysretq?)\s*$', assembly, re.M)
    assert 'handler_pf' not in run('nm', obj).decode()
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', LINKER, '-o', elf, obj, subject['object'])
    assert not run('nm', '-u', elf).strip()
    run('objcopy', '-O', 'elf32-i386', elf, image)
    symbols = bind(elf, image, {'usercopy': subject})
    extents = {name: (symbols[name], size) for name, size in (
        ('pml4', 4096), ('pdpt', 4096), ('kernel_pd', 4096), ('user_pt', 4096),
        ('idt', 4096), ('tss', 104), ('boot_stack', 16384), ('fault_stack', 16384),
        ('user_first', 8192), ('kernel_first', 8192), ('metadata', 256),
        ('observed_regs', 128), ('terminal_frame', 160))}
    for name, (base, size) in extents.items():
        assert base >= 0x100000 and base + size < 0x400000, name
    for i, (name, (base, size)) in enumerate(extents.items()):
        for other, (start, extent) in list(extents.items())[i+1:]:
            assert base + size <= start or start + extent <= base, (name, other)
    assert symbols['user_second'] - symbols['user_first'] == 4096
    assert symbols['kernel_second'] - symbols['kernel_first'] == 4096
    result = dict(image=str(image), elf=str(elf), image_sha256=sha(image.read_bytes()),
                  elf_sha256=sha(elf.read_bytes()), observer_sha256=sha(obj.read_bytes()),
                  subjects={'usercopy': subject}, defines=case['defines'], symbols=symbols,
                  extents=extents, disjoint_physical_resources=True,
                  user_virtual_window=[USER, USER+8192], assembly_pf_handler=False,
                  assembly_iret=False, assembly_swapgs=False)
    (directory / 'build.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    return result


def decode(data):
    assert data[:5] == b'UCP01', data[:80]
    at, result = 5, {}
    for name, size in (('metadata', 256), ('registers', 128), ('terminal', 160),
                       ('user', 8192), ('kernel', 8192), ('guards', 64)):
        result[name] = data[at:at+size]
        assert len(result[name]) == size
        at += size
    assert len(data) == at, (len(data), at)
    return result


def words(data):
    return struct.unpack('<' + 'Q' * (len(data) // 8), data)


def observe(qemu, directory, board, binding):
    debug, trace = directory / (board + '.frames'), directory / (board + '.trace')
    command = [str(qemu), '-accel', 'tcg', '-machine', board, '-cpu', 'qemu64', '-m', '64',
        '-nodefaults', '-display', 'none', '-serial', 'none', '-monitor', 'none', '-no-reboot',
        '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-debugcon', 'file:' + str(debug),
        '-kernel', binding['image'], '-d', 'int', '-D', str(trace)]
    assert sha(Path(binding['image']).read_bytes()) == binding['image_sha256']
    bind(Path(binding['elf']), Path(binding['image']), binding['subjects'])
    result = dict(command=command, timeout=False)
    try:
        process = subprocess.run(command, capture_output=True, timeout=20)
        result['exit'] = process.returncode
        (directory / (board + '.stdout')).write_bytes(process.stdout)
        (directory / (board + '.stderr')).write_bytes(process.stderr)
    except subprocess.TimeoutExpired as error:
        result.update(exit=None, timeout=True)
        (directory / (board + '.stdout')).write_bytes(error.stdout or b'')
        (directory / (board + '.stderr')).write_bytes(error.stderr or b'')
        raise
    finally:
        (directory / (board + '.process.json')).write_text(json.dumps(result, indent=2) + '\n')
    assert result['exit'] == 33 and not result['timeout'], result
    raw = debug.read_bytes()
    return dict(process=result, data=decode(raw), events=events(trace.read_text()),
                frames_sha256=sha(raw), trace_sha256=sha(trace.read_bytes()))


def verify(actual, case, binding, shape):
    data, hardware, s = actual['data'], actual['events'], binding['symbols']
    d = case['defines']; direction = d.get('UC_DIRECTION', 0)
    offset, count, prefix = d.get('UC_OFFSET', 128), d.get('UC_COUNT', 64), case['prefix']
    meta, regs, terminal = map(words, (data['metadata'], data['registers'], data['terminal']))
    assert data['guards'] == struct.pack('<8Q', *([GUARD] * 8)), 'resident guards changed'
    assert (meta[6], meta[7]) == (s['gs_marker'], s['kgs_marker']), 'GS/KGS bases changed'
    assert meta[9] & 0x80010000 == 0x80010000 and meta[10] == s['pml4']
    assert not meta[11] & 0x211000
    assert meta[14] == 0x18
    if not d.get('UC_RETRY'):
        assert not any(meta[16:]), 'unexpected metadata bytes changed'
    text_base = s['native_usercopy']
    assert text_base <= meta[8] < text_base + binding['subjects']['usercopy']['native_text_size']
    assert all(not event['software'] for event in hardware)
    fault = case.get('error')
    wanted_vectors = ([14] if fault is not None else []) + ([6] if case.get('refusal') else [])
    assert [row['vector'] for row in hardware] == wanted_vectors, hardware
    if fault is not None:
        row = hardware[0]
        name = case.get('fault_site', 'to_store' if direction == 1 else 'from_load')
        wanted_rip = s[name] if name in s else text_base + shape[name]
        wanted_cr2 = case.get('cr2', USER + offset + prefix)
        assert (row['cpl'], row['cs'], row['error'], row['rip'], row['cr2']) == (
            0, 0x18, fault, wanted_rip, wanted_cr2), row
        assert row['registers']['rdi'] == USER + offset + prefix
        assert row['registers']['rdx'] == count
        assert row['registers']['rcx'] == direction
        if not case.get('refusal'):
            assert row['registers']['r8'] == prefix
            assert row['registers']['rsi'] == s['kernel_first'] + 128 + prefix
            for at, register in enumerate(REGISTERS):
                if register != 'rax':
                    assert regs[at] == row['registers'][register], (
                        'interrupted register restoration', register, regs[at],
                        row['registers'][register])
            assert meta[5] & ~0x10000 == row['rflags'] & ~0x10000, (
                'interrupted flags restoration', meta[5], row['rflags'])
        assert not row['rflags'] & 0x200
        assert row['cr3'] == s['pml4']
    if case.get('refusal'):
        last = hardware[-1]
        assert meta[:2] == (6, 0) and last['cpl'] == 0
        assert last['rip'] - text_base == shape['named_guards'][case['guard']], (
            'refusal at wrong native guard', case['guard'], last['rip'] - text_base)
        assert terminal[:15] == tuple(last['registers'][name] for name in REGISTERS)
        assert terminal[15:19] == (last['rip'], last['cs'], last['rflags'] | 0x10000,
                                  last['registers']['rsp'])
        assert not any(regs), 'a fatal copy incorrectly returned'
    else:
        assert meta[:2] == (0, 0) and not any(terminal)
        assert regs[14] == (case['result'] & U64) and meta[3] == regs[14]
        assert regs[15] == meta[4] == s['boot_top'] - d.get('UC_STACK_SKEW', 0), 'call stack changed'
        assert meta[15] == 0x10
        for at, value in CANARIES.items():
            assert regs[at] == value, ('callee saved register', at, regs[at], value)
        assert not meta[5] & 0x200, 'copy returned with IF set'
        assert bool(meta[5] & 0x400) == bool(d.get('UC_DF_SET')), 'copy changed DF'
        if d.get('UC_RETRY'):
            retry = meta[16:]
            assert retry[14] == 32 and retry[15] == meta[4], 'subsequent copy result/stack'
            for at, value in CANARIES.items():
                assert retry[at] == value, ('subsequent callee saved register', at)
            assert retry[7] == 32 and retry[9:13] == (
                USER + 288, s['kernel_first'] + 416, 32, direction)
    expected_user = bytearray((19*i+7) & 255 for i in range(8192))
    expected_kernel = bytearray(b'\xa5' * 8192)
    if not case.get('refusal') and prefix:
        if direction == 0:
            expected_kernel[128:128+prefix] = expected_user[offset:offset+prefix]
        else:
            expected_user[offset:offset+prefix] = expected_kernel[128:128+prefix]
    if d.get('UC_RETRY'):
        if direction == 0:
            expected_kernel[384:416] = expected_user[256:288]
        else:
            expected_user[256:288] = expected_kernel[384:416]
    assert data['user'] == expected_user, 'complete physical user pages differ'
    assert data['kernel'] == expected_kernel, 'complete resident kernel pages differ'
    expected_pte = (1 << 63) | s['user_first'] | 7
    assert meta[12] & ~0x60 == expected_pte
    expected_second = ((1 << 63) | s['user_second'] | d['UC_SECOND_PTE']) if d.get('UC_SECOND_PTE') else 0
    assert meta[13] & ~0x60 == expected_second
    actual['observations'] = dict(exact_native_fault_sites=True, exact_fault_error=fault,
        exact_partial_prefix=prefix, actual_recovered_faults=int(fault is not None and not case.get('refusal')),
        refusal=bool(case.get('refusal')), full_user_and_kernel_pages=True,
        callee_saved_and_rsp_preserved=not case.get('refusal'), both_gs_bases_preserved=True,
        all_resident_guards_preserved=True, numeric_user_window=[USER, USER+8192],
        full_interrupted_gpr_and_flags_checked=bool(fault is not None and not case.get('refusal')),
        subsequent_resident_copy_checked=bool(d.get('UC_RETRY')),
        physical_resources_disjoint=True, kernel_faults_are_not_user_copy_credit=True)


def source_inputs():
    paths = {Path(__file__).resolve(), FIXTURE, LINKER, SOURCE,
             ROOT / 'tools/hia_usercopy_overlay.py', ROOT / 'tools/bootstrap_hia_usercopy.py',
             ROOT / 'compatibility/hia-usercopy-toolchain-lock.json'}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_file() and path.is_relative_to(ROOT) and not any(part in ('.toolchain', 'build') for part in path.parts):
                paths.add(path)
    return paths


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path, required=True)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--qemu-binary', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--case', choices=tuple(cases()))
    parser.add_argument('--board', choices=('pc', 'q35'))
    args = parser.parse_args()
    from tools import bootstrap_hia_usercopy as bootstrap
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-usercopy-guest.v1', status='FAIL',
                  full_linux_acceptance='HOLD', cases=[], source_inputs={},
                  development_filtered=bool(args.case or args.board),
                  syscall_entry_qualified=False, general_usercopy_qualified=False)
    def save():
        (out / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    try:
        report['compiler'] = bootstrap.validate_compiler(args.compiler_dir.resolve())
        compiler = args.compiler_dir.resolve() / 'compiler-rebuilt-2'
        qemu = Path(shutil.which(str(args.qemu)) or args.qemu).resolve()
        binary = Path(shutil.which(str(args.qemu_binary)) or args.qemu_binary).resolve() \
            if args.qemu_binary is not None else qemu
        assert qemu.is_file() and binary.is_file()
        report['tools'] = {name: dict(path=str(path), sha256=sha(path.read_bytes())) for name, path in
            (('compiler', compiler), ('qemu_launcher', qemu), ('qemu_binary', binary),
             ('cc', Path(shutil.which('cc')).resolve()), ('ld', Path(shutil.which('ld')).resolve()))}
        report['qemu_version'] = run(qemu, '--version').decode().strip()
        paths = source_inputs()
        frozen = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        report['source_inputs'] = frozen
        for path in paths:
            target = out / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(path.read_bytes())
        subject = compile_object(compiler, SOURCE.read_bytes(), out / 'native-object', alias='native_usercopy')
        shape = native_shape(subject)
        qualification = json.loads((args.compiler_dir / 'report.json').read_bytes())
        shape['named_guards'] = qualification['usercopy']['guard_offsets']
        assert set(shape['named_guards'].values()) == set(shape['guards'][:-1])
        report.update(subject=subject, shape=shape); save()
        selected = {args.case: cases()[args.case]} if args.case else cases()
        for name, case in selected.items():
            binding = build(out / name, case, subject)
            for board in ([args.board] if args.board else ('pc', 'q35')):
                row = dict(name=name, board=board, status='FAIL', case=case, binding=binding)
                report['cases'].append(row); save()
                try:
                    actual = observe(qemu, out / name, board, binding)
                    verify(actual, case, binding, shape)
                    row.update({key: value for key, value in actual.items() if key != 'data'})
                    row['observed_sha256'] = {key: sha(value) for key, value in actual['data'].items()}
                    row['status'] = 'PASS'
                except Exception as error:
                    row['error'] = repr(error)
                save(); print(json.dumps({key: row.get(key) for key in ('name', 'board', 'status', 'error')}), flush=True)
        assert all(row['status'] == 'PASS' for row in report['cases'])
        assert frozen == {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
        assert report['compiler'] == bootstrap.validate_compiler(args.compiler_dir.resolve())
        report.update(status='PASS', executions=len(report['cases']),
                      recovered_native_page_faults=sum(row['observations']['actual_recovered_faults'] for row in report['cases']),
                      all_inputs_reread=True)
    except Exception as error:
        report['error'] = repr(error)
    finally:
        save()
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
