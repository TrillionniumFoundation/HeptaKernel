#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare native debug-port output and its SysV ABI on real PC/Q35 CPUs.

The host formats complete expected lines independently. The assembly fixture
owns only mode entry, argument supply, return/IF/callee-save observation and
test termination; it never writes the production debug port.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native qualification requires Python assertions')

import virtio_blk_legacy_support as support
from test_x86_virtio_blk_legacy import QEMU_SHA256

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import bootstrap_hia_kernel as kernel

SOURCE = ROOT / 'src/disk_init_stop_report.hepta'
ABI = ROOT / 'compatibility/disk-init-stop-report-abi.json'
BOOT = ROOT / 'tests/fixtures/disk_init_stop_report.S'
LINKER = ROOT / 'tests/fixtures/disk_init_stop_report.ld'
sha, identity, elf = support.sha, support.identity, support.elf


def source_paths():
    return {SOURCE, ABI, BOOT, LINKER, Path(__file__).resolve(),
            Path(support.__file__).resolve(), Path(kernel.__file__).resolve(),
            kernel.LOCK, ROOT / 'tests/test_x86_virtio_blk_legacy.py'}


def write_json(path, data):
    Path(path).write_text(json.dumps(data, sort_keys=True, indent=2) + '\n')


def run(output, name, argv, commands, *, data=None, env=None):
    argv = list(map(str, argv))
    completed = subprocess.run(argv, input=data, capture_output=True,
                               env=env, timeout=40)
    for stream in ('stdout', 'stderr'):
        (output / (name + '.' + stream)).write_bytes(getattr(completed, stream))
    commands.append(dict(argv=argv, returncode=completed.returncode,
                         input_sha256=None if data is None else sha(data),
                         environment=env, stdout_sha256=sha(completed.stdout),
                         stderr_sha256=sha(completed.stderr)))
    write_json(output / 'commands.json', commands)
    assert completed.returncode == 0, (name, completed.returncode, completed.stderr)
    return completed.stdout


def binding(subject, linked, converted):
    original = elf(subject)
    assert original['bits'] == 64 and original['kind'] == 1
    exported = {n for n, row in original['symbols'].items() if row['info'] >> 4 == 1}
    assert exported == {'f0'}
    assert all(not row['size'] for row in original['sections'].values() if row['type'] in (4, 9))
    assert not any(row['size'] and row['flags'] & 2 and name != '.text'
                   for name, row in original['sections'].items())
    native = original['sections']['.text']['data']
    assert native
    allocated = None
    results = []
    for width, image in ((64, linked), (32, converted)):
        parsed = elf(image)
        assert parsed['bits'] == width and parsed['kind'] == 2
        symbols = parsed['symbols']
        assert parsed['entry'] == symbols['_start']['value']
        current = {n: (r['address'], r['size'], r['flags'], r['type'], r['data'])
                   for n, r in parsed['sections'].items() if r['flags'] & 2}
        if allocated is not None:
            assert allocated == current
        allocated = current
        loads = [r for r in parsed['segments'] if r['type'] == 1]
        assert loads and all(r['address'] == r['physical'] for r in loads)
        assert all(0x100000 <= r['address'] < r['address'] + r['memory_bytes'] < 0x400000
                   for r in loads)
        assert all(r['flags'] in (5, 6) for r in loads)
        for section in parsed['sections'].values():
            if not section['flags'] & 2 or not section['size']:
                continue
            owners = [r for r in loads if r['address'] <= section['address']
                      and section['address'] + section['size'] <= r['address'] + r['memory_bytes']]
            assert len(owners) == 1
            owner = owners[0]
            if section['type'] != 8:
                offset = owner['offset'] + section['address'] - owner['address']
                assert image[offset:offset + section['size']] == section['data']
        base = symbols['f0']['value'] - original['symbols']['f0']['value']
        assert support.section_bytes_at(parsed, base, len(native)) == native
        call = symbols['subject_call_site']['value']
        after = symbols['subject_call_return']['value']
        code = support.section_bytes_at(parsed, call, 5)
        assert after == call + 5 and code[0] == 0xe8
        assert after + struct.unpack_from('<i', code, 1)[0] == symbols['f0']['value']
        results.append(dict(bits=width, image_sha256=sha(image), native_text_base=base,
                            native_text_sha256=sha(native), native_text_bytes=len(native),
                            call_site=call, call_return=after, call_bytes_hex=code.hex(),
                            all_native_and_load_bytes_compared=True))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    for name, value in vars(args).items():
        setattr(args, name, value.resolve())
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-stop-report-qualification.v1',
                  status='FAIL', output=str(output), results=[], full_linux_acceptance='HOLD',
                  production_subject_halts_cpu=False, production_debug_exit=False,
                  bounded_debug_output_only=True, default_runtime_integration_qualified=False)
    def save():
        write_json(output / 'report.json', report)
    try:
        qualification = kernel.validate_compiler(args.compiler_dir)
        compiler = args.compiler_dir / 'compiler-rebuilt-2'
        sources = {str(p.relative_to(ROOT)): identity(p) for p in source_paths()}
        for name, row in sources.items():
            retained = output / 'inputs' / name
            retained.parent.mkdir(parents=True, exist_ok=True)
            data = (ROOT / name).read_bytes()
            assert sha(data) == row['sha256']
            retained.write_bytes(data)
        tools = {name: identity(Path(shutil.which(name)).resolve())
                 for name in ('cc', 'ld', 'nm', 'objcopy', 'objdump')}
        tools.update(compiler=identity(compiler), qemu=identity(args.qemu),
                     qemu_binary=identity(args.qemu_binary),
                     python=identity(Path(sys.executable).resolve()))
        assert tools['qemu_binary']['sha256'] == QEMU_SHA256
        source = SOURCE.read_bytes()
        abi = json.loads(ABI.read_bytes())
        assert abi['schema'] == 'heptakernel.disk-init-stop-report-abi.v1'
        assert abi['source_sha256'] == sha(source)
        assert abi['arguments'] == ['phase:u64', 'status:u64']
        assert abi['effects'] == ['privilege', 'trap']
        assert abi['status'] == dict(success=0, interrupts_enabled=16)
        assert abi['debug_port'] == 233 and abi['output_bytes'] == 66
        assert abi['format'] == 'disk-init stop phase=0x{phase:016x} status=0x{status:016x}\n'
        assert not abi['debug_exit_used'] and not abi['halts_cpu']
        commands = []
        native = run(output, 'compile-0', [compiler], commands, data=source, env={'PATH': ''})
        assert native == run(output, 'compile-1', [compiler], commands, data=source, env={'PATH': ''})
        subject = output / 'native.o'
        subject.write_bytes(native)
        assert not run(output, 'native-undefined', ['nm', '-u', subject], commands).strip()
        run(output, 'native-disassembly', ['objdump', '-dr', subject], commands)
        version = run(output, 'qemu-version', [args.qemu, '--version'], commands).decode()
        assert '10.0.13' in version
        report.update(source_inputs=sources, tools=tools, compiler_qualification=qualification,
                      abi=abi, subject=identity(subject), reproducible_empty_path_compiles=2,
                      native_text_sha256=sha(elf(native)['sections']['.text']['data']))
        save()
        cases = [
            ('zero', 0, 0, False),
            ('ones', 0xffffffffffffffff, 0xffffffffffffffff, False),
            ('every-digit', 0x0123456789abcdef, 0xfedcba9876543210, False),
            ('leading-zeroes', 1, 9, False),
            ('high-bit', 0x8000000000000000, 0x7fffffffffffffff, False),
            ('alternating', 0x55aa55aa55aa55aa, 0xaa55aa55aa55aa55, False),
            ('runtime-refusal', 2, 6, False),
            ('runtime-trap', 15, 0x8000000000000000, False),
            ('interrupts-enabled', 0x0123456789abcdef, 0xfedcba9876543210, True),
        ]
        for name, phase, status, enabled in cases:
            case = output / name
            case.mkdir()
            commands = []
            observer, linked, image = (case / n for n in ('observer.o', 'guest.elf', 'guest32.elf'))
            flags = [f'-DHIA_TEST_PHASE={phase:#x}', f'-DHIA_TEST_STATUS={status:#x}']
            if enabled:
                flags.append('-DHIA_TEST_IF_ENABLED=1')
            run(case, 'assemble', ['cc', '-m64', '-c', '-nostdlib', '-fno-pie', *flags,
                                   BOOT, '-o', observer], commands)
            assert run(case, 'observer-undefined', ['nm', '-u', observer], commands).decode().split() == ['U', 'f0']
            run(case, 'link', ['ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
                               '-T', LINKER, '-o', linked, observer, subject], commands)
            run(case, 'convert', ['objcopy', '-O', 'elf32-i386', linked, image], commands)
            retained_binding = binding(native, linked.read_bytes(), image.read_bytes())
            expected = b'' if enabled else f'disk-init stop phase=0x{phase:016x} status=0x{status:016x}\n'.encode('ascii')
            assert len(expected) == (0 if enabled else 66)
            for board in ('pc', 'q35'):
                argv = [args.qemu, '-machine', board, '-cpu', 'qemu64', '-smp', '1', '-m', '64M',
                        '-accel', 'tcg', '-display', 'none', '-serial', 'none', '-monitor', 'none',
                        '-no-reboot', '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04',
                        '-debugcon', 'stdio', '-global', 'isa-debugcon.iobase=0xe9', '-kernel', image]
                completed = subprocess.run(list(map(str, argv)), capture_output=True,
                                           env=dict(os.environ, LC_ALL='C'), timeout=20)
                (case / (board + '.stdout')).write_bytes(completed.stdout)
                (case / (board + '.stderr')).write_bytes(completed.stderr)
                row = dict(case=name, board=board, phase=phase, input_status=status,
                           input_if=enabled, argv=list(map(str, argv)), returncode=completed.returncode,
                           expected_native_status=16 if enabled else 0,
                           expected_stdout=expected.decode('ascii'), stdout=completed.stdout.decode('ascii'),
                           output_bytes_compared=len(expected), image_binding=retained_binding,
                           status='FAIL', callee_saved_registers=['rbx', 'rbp', 'r12', 'r13', 'r14', 'r15'])
                report['results'].append(row)
                save()
                assert completed.returncode == 33 and completed.stdout == expected, row
                row.update(status='PASS', exact_return_status_observed=True,
                           caller_stack_preserved=True, if_state_preserved=True,
                           callee_saved_registers_preserved=True)
                save()
        for name, row in sources.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        for row in tools.values():
            assert identity(row['path']) == row
        assert subject.read_bytes() == native
        assert kernel.validate_compiler(args.compiler_dir) == qualification
        files = {}
        for path in sorted(output.rglob('*')):
            if path.is_file() and path.name != 'report.json':
                files[str(path.relative_to(output))] = identity(path)
        report.update(status='PASS', boots=len(report['results']),
                      successful_output_calls=sum(not r['input_if'] for r in report['results']),
                      if_refusals=sum(r['input_if'] for r in report['results']),
                      debug_bytes_compared=sum(r['output_bytes_compared'] for r in report['results']),
                      all_sources_tools_and_native_object_reread=True, artifacts=files)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    print(json.dumps({k: report[k] for k in ('status', 'boots', 'successful_output_calls',
                                           'if_refusals', 'debug_bytes_compared', 'output')}))


if __name__ == '__main__':
    main()
