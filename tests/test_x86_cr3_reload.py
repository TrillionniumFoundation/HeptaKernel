#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe native same-root CR3 invalidation and bounded refusals in QEMU.

The separate freestanding fixture primes a supervisor alias, changes its PTE,
and demonstrates an actually stale translation before calling the unchanged
HIA owner. Successful native reload must reveal the new physical page. A HIA
control compiled without the CR3 write must fail at that final observation.
No native privileged function is executed on the host; this test does not
qualify the default disk-init image or general live/SMP mapping updates.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native CR3 qualification requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import bootstrap_hia_kernel as kernel
from test_x86_virtio_blk_legacy import QEMU_SHA256

SOURCE = ROOT / 'src/x86_cr3_switch.hepta'
FIXTURE = ROOT / 'tests/fixtures/x86_cr3_reload.S'
LINKER = ROOT / 'tests/fixtures/x86_cr3_reload.ld'
OLD = 0x1122334455667788
NEW = 0xa1b2c3d4e5f60718
FIELDS = ('result', 'status', 'before', 'after', 'primed', 'stale', 'final', 'flags', 'phase')
CASES = (
    ('same-root', 0, 0), ('interrupts-enabled', 1, 16),
    ('stale-expected-root', 2, 9), ('expected-root-flags', 3, 9),
    ('null-candidate', 4, 6), ('unaligned-candidate', 5, 6),
    ('physical-width-low', 6, 6), ('physical-width-high', 7, 6),
    ('candidate-outside-width', 8, 6),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def write_json(path, data):
    Path(path).write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')


def command(directory, name, argv, commands, **kwargs):
    argv = list(map(str, argv))
    completed = subprocess.run(argv, capture_output=True, timeout=40, **kwargs)
    stdout, stderr = directory / (name + '.stdout'), directory / (name + '.stderr')
    stdout.write_bytes(completed.stdout)
    stderr.write_bytes(completed.stderr)
    row = dict(argv=argv, exit=completed.returncode,
               stdout=identity(stdout), stderr=identity(stderr))
    if 'input' in kwargs:
        row['input_sha256'] = sha(kwargs['input'])
    if 'env' in kwargs:
        row['environment'] = kwargs['env']
    commands.append(row)
    assert completed.returncode == 0, row
    return completed.stdout


def section(path, output, directory, name, commands):
    command(directory, name, ['objcopy', '-O', 'binary', '--only-section=.text', path, output], commands)
    raw = output.read_bytes()
    assert raw
    return raw


def symbols(path, directory, name, commands):
    raw = command(directory, name, ['nm', '-n', path], commands)
    result = {}
    for line in raw.decode().splitlines():
        fields = line.split()
        if len(fields) == 3:
            assert fields[2] not in result
            result[fields[2]] = int(fields[0], 16)
    return result


def compile_owner(directory, source, compiler, commands):
    directory.mkdir()
    subject = directory / 'subject.hepta'
    subject.write_bytes(source)
    first = command(directory, 'compile-0', [compiler], commands, input=source, env={'PATH': ''})
    second = command(directory, 'compile-1', [compiler], commands, input=source, env={'PATH': ''})
    assert first == second
    raw, named = directory / 'subject.o', directory / 'named.o'
    raw.write_bytes(first)
    assert not command(directory, 'undefined-original', ['nm', '-u', raw], commands).strip()
    text = section(raw, directory / 'subject.text', directory, 'extract-original', commands)
    command(directory, 'name-export', ['objcopy', '--redefine-sym', 'f0=native_cr3_switch', raw, named], commands)
    assert section(named, directory / 'named.text', directory, 'extract-named', commands) == text
    assert raw.read_bytes() == first
    table = symbols(named, directory, 'symbols', commands)
    return dict(source=identity(subject), original=identity(raw), object=identity(named),
                text_sha256=sha(text), native_symbol_offset=table['native_cr3_switch'],
                empty_path_identical_compiles=2, public_symbol_rename_only=True), text


def build_image(directory, case, owner, native_text, commands):
    directory.mkdir()
    observer, linked, image = (directory / name for name in ('fixture.o', 'guest.elf', 'guest32.elf'))
    command(directory, 'assemble', ['cc', '-c', '-m64', '-nostdlib', '-fno-pie',
            '-DRELOAD_CASE=' + str(case), FIXTURE, '-o', observer], commands)
    command(directory, 'link', ['ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
            '-T', LINKER, '-o', linked, observer, owner['object']['path']], commands)
    assert not command(directory, 'undefined-linked', ['nm', '-u', linked], commands).strip()
    command(directory, 'container', ['objcopy', '-O', 'elf32-i386', linked, image], commands)
    actual = section(linked, directory / 'linked.text', directory, 'extract-linked', commands)
    assert section(image, directory / 'image.text', directory, 'extract-image', commands) == actual
    table = symbols(linked, directory, 'symbols-linked', commands)
    sections = command(directory, 'sections', ['objdump', '-h', linked], commands).decode()
    row, = [line.split() for line in sections.splitlines()
            if len(line.split()) >= 6 and line.split()[1] == '.text']
    base = int(row[3], 16)
    start = table['native_cr3_switch'] - owner['native_symbol_offset'] - base
    assert actual[start:start + len(native_text)] == native_text
    site, returned = table['native_call_site'], table['native_call_return']
    call = actual[site - base:returned - base]
    assert len(call) == 5 and call[0] == 0xe8
    assert returned + struct.unpack_from('<i', call, 1)[0] == table['native_cr3_switch']
    assert table['__bss_end'] < 0x200000 and table['pml4'] % 4096 == 0
    disassembly = command(directory, 'observer-disassembly', ['objdump', '-d', observer], commands).decode()
    long_mode = disassembly.split('<long_mode>:', 1)[1].split('<report>:', 1)[0]
    assert not re.search(r'\b(?:invlpg|invpcid)\b|\bmov\w*\s+[^\n]*,\s*%cr3\b', long_mode)
    return dict(observer=identity(observer), linked=identity(linked), image=identity(image),
                native_text_sha256=sha(native_text), native_text_unchanged_in_both_containers=True,
                direct_native_call_hex=call.hex(), pml4=table['pml4'],
                observer_has_no_post_boot_tlb_invalidation=True)


def run_case(directory, board, label, expected_status, built, args, *, skip_write=False):
    log = directory / (board + '.debug.log')
    argv = [str(args.qemu), '-machine', board, '-accel', 'tcg', '-cpu', 'qemu64',
            '-smp', '1', '-m', '32M', '-nodefaults', '-no-user-config',
            '-display', 'none', '-serial', 'none', '-monitor', 'none', '-no-reboot',
            '-chardev', 'file,id=debug,path=' + str(log),
            '-device', 'isa-debugcon,iobase=0xe9,chardev=debug',
            '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04',
            '-kernel', built['image']['path']]
    row = dict(case=label, board=board, command=argv, status='FAIL',
               image=built['image'], skip_write_control=skip_write)
    try:
        result = subprocess.run(argv, capture_output=True, timeout=20)
        stdout, stderr = directory / (board + '.stdout'), directory / (board + '.stderr')
        stdout.write_bytes(result.stdout)
        stderr.write_bytes(result.stderr)
        row.update(exit=result.returncode, stdout=identity(stdout), stderr=identity(stderr), debug=identity(log))
        match = re.fullmatch(rb'HIA-CR3-RELOAD ((?:[0-9a-f]{16} ){9})\n', log.read_bytes())
        assert match, ('missing or ambiguous complete fixture record', row)
        values = dict(zip(FIELDS, (int(value, 16) for value in match[1].split())))
        row['observed'] = values
        assert values['before'] == values['after'] == built['pml4']
        assert values['primed'] == values['stale'] == OLD
        assert values['status'] == expected_status
        assert bool(values['flags'] & 512) == (label == 'interrupts-enabled')
        if skip_write:
            assert (result.returncode, values['result'], values['phase'], values['final']) == (127, 1, 7, OLD)
        else:
            assert (result.returncode, values['result'], values['phase']) == (99, 0, 8)
            assert values['final'] == (NEW if expected_status == 0 else OLD)
        row.update(status='PASS', same_root_cr3_compared=True, primed_stale_translation_observed=True,
                   new_mapping_observed=values['final'] == NEW,
                   refusal_preserves_live_root_and_stale_translation=expected_status != 0,
                   missing_write_detected_at_alias_read=skip_write)
    except BaseException as error:
        row['error'] = repr(error)
        raise
    finally:
        write_json(directory / (board + '.json'), row)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    for name, value in vars(args).items():
        setattr(args, name, value.resolve())
    args.output.mkdir(parents=True, exist_ok=False)
    commands = []
    images = []
    report = dict(schema='heptakernel.native-cr3-same-root-reload.v1', status='FAIL',
                  output=str(args.output), commands=commands, cases=[], subjects={},
                  default_disk_init_image_qualified=False, general_live_mapping_update_qualified=False,
                  smp_tlb_shootdown_qualified=False, physical_width_sampled_from_cpuid=False,
                  fixed_root_below_2m=True, full_linux_acceptance='HOLD')
    try:
        source_paths = (SOURCE, FIXTURE, LINKER, Path(__file__).resolve(),
                        Path(kernel.__file__).resolve(), kernel.LOCK,
                        ROOT / 'tests/test_x86_virtio_blk_legacy.py')
        originals = {str(path.relative_to(ROOT)): identity(path) for path in source_paths}
        report['source_inputs'] = originals
        for path in source_paths:
            target = args.output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
            assert sha(target.read_bytes()) == originals[str(path.relative_to(ROOT))]['sha256']
        report['compiler_qualification'] = kernel.validate_compiler(args.compiler_dir)
        compiler = args.compiler_dir / 'compiler-rebuilt-2'
        report['tools'] = {name: identity(shutil.which(name)) for name in ('cc', 'ld', 'nm', 'objcopy', 'objdump')}
        report['tools'].update(compiler=identity(compiler), qemu=identity(args.qemu),
                               qemu_binary=identity(args.qemu_binary), python=identity(sys.executable))
        report['qemu_version'] = command(args.output, 'qemu-version', [args.qemu, '--version'], commands).decode()
        assert report['tools']['qemu_binary']['sha256'] == QEMU_SHA256
        assert '10.0.13' in report['qemu_version']
        source = SOURCE.read_bytes()
        instruction = b'  _ = x86.cr3.write(accepted)\n'
        assert source.count(instruction) == 1
        native, native_text = compile_owner(args.output / 'native', source, compiler, commands)
        control_source = source.replace(instruction, b'')
        control, control_text = compile_owner(args.output / 'skip-write-control', control_source, compiler, commands)
        assert native_text != control_text
        assert native_text.count(bytes.fromhex('0f22d8')) == 1
        assert bytes.fromhex('0f22d8') not in control_text
        report['subjects'] = dict(native=native, compiled_skip_write=control)
        for label, case, status in (*CASES, ('compiled-skip-write', 0, 0)):
            skip = label == 'compiled-skip-write'
            directory = args.output / label
            built = build_image(directory, case, control if skip else native,
                                control_text if skip else native_text, commands)
            images.append(built)
            write_json(directory / 'image.json', built)
            for board in ('pc', 'q35'):
                row = run_case(directory, board, label, status, built, args, skip_write=skip)
                report['cases'].append(row)
                write_json(args.output / 'report.json', report)
        assert kernel.validate_compiler(args.compiler_dir) == report['compiler_qualification']
        assert {str(path.relative_to(ROOT)): identity(path) for path in source_paths} == originals
        for relative, row in originals.items():
            assert sha((args.output / 'inputs' / relative).read_bytes()) == row['sha256']
        for row in report['tools'].values():
            assert identity(row['path']) == row
        for owner in (native, control):
            for key in ('source', 'original', 'object'):
                assert identity(owner[key]['path']) == owner[key]
        assert Path(native['source']['path']).read_bytes() == source
        assert Path(control['source']['path']).read_bytes() == control_source
        for built in images:
            for key in ('observer', 'linked', 'image'):
                assert identity(built[key]['path']) == built[key]
        for row in report['cases']:
            for key in ('image', 'stdout', 'stderr', 'debug'):
                assert identity(row[key]['path']) == row[key]
        assert len(report['cases']) == 20
        report.update(status='PASS', boots=len(report['cases']), successful_reload_boots=2,
                      refusal_boots=16, compiled_skip_write_control_boots=2,
                      unchanged_native_source_compiled_and_executed=True,
                      all_sources_tools_and_native_inputs_reread=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        write_json(args.output / 'report.json', report)
    print(json.dumps({name: report[name] for name in
          ('status', 'boots', 'successful_reload_boots', 'refusal_boots', 'compiled_skip_write_control_boots')}))


if __name__ == '__main__':
    main()
