#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Collect exact legacy/arena GS and syscall-setup boundary behavior on PC/Q35.

The collector receives integer arguments only. The external oracle checks
returns, all six affected MSRs, all callee-saved registers, IF, the caller stack,
and every subject/guard byte. These small fixtures do not qualify the runtime.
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
    raise SystemExit('Arena entry qualification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import disk_init_resource_layout as layout
import ext2_vfs_syscall_build_support as native
import virtio_blk_legacy_support as support
from test_x86_virtio_blk_legacy import QEMU_SHA256

BOOT = ROOT / 'tests/fixtures/disk_init_arena_entry.S'
LINKER = ROOT / 'tests/fixtures/disk_init_arena_entry.ld'
HIGH = 0xffff800000000000
GS, SETUP = 0, 1
STRIDE = 264
sha, identity, elf = support.sha, support.identity, support.elf
GDT = struct.pack('<9Q', 0, 0x00af9a000000ffff, 0x00cf92000000ffff,
                  0, 0, 0, 0, 0x00cff2000000ffff, 0x00affa000000ffff)


def cases():
    rows = []
    def add(label, kind, root, target, stack=0, mode=0):
        rows.append(dict(label=label, arguments=[kind, root, target, stack, mode]))
    for label, root, callback, top in (
        ('low', 0x180000, 0x100000, 0x200000),
        ('old-last-descriptor', 0x3ffff0, 0x3fffff, 0x300000),
        ('old-last-stack', 0x180000, 0x3fffff, 0x400000),
        ('old-first-new-callback', 0x180000, 0x400000, 0x400000),
        ('new-low', 0x400000, 0x400100, 0x480000),
        ('new-last-descriptor', 0x5deff0, 0x5defff, 0x500000),
        ('new-last-stack', 0x410000, 0x410100, 0x5df000),
        ('touch-stack-low', 0x43fff0, 0x100000, 0x480000),
        ('touch-stack-top', 0x480000, 0x100000, 0x480000),
        ('overlap-stack', 0x440000, 0x100000, 0x480000),
        ('descriptor-after-last', 0x5df000, 0x100000, 0x300000),
        ('descriptor-unaligned', 0x5deff8, 0x100000, 0x300000),
        ('callback-at-limit', 0x180000, 0x5df000, 0x300000),
        ('stack-after-limit', 0x180000, 0x100000, 0x5df010),
        ('stack-unaligned', 0x180000, 0x100000, 0x300008),
        ('root-below-kernel', 0x80000, 0x100000, 0x300000),
    ):
        add('gs-' + label, GS, root, callback, top)
    for name, address in (('dma', 0x5e0000), ('context', 0x5f0000), ('user-window', 0x600000)):
        add('gs-' + name + '-root', GS, address, 0x100000, 0x300000)
        add('gs-' + name + '-callback', GS, 0x180000, address, 0x300000)
        add('gs-' + name + '-stack', GS, 0x180000, 0x100000, address)
    for mode, name in ((1, 'if'), (2, 'stale'), (3, 'words')):
        add('gs-' + name, GS, 0x180000, 0x100000, 0x300000, mode)
    for label, root, target in (
        ('low', 0x180000, HIGH + 0x100000),
        ('old-last-gdt', 0x3fffb8, HIGH + 0x3fffff),
        ('old-first-new-gdt', 0x3fffc0, HIGH + 0x100000),
        ('old-first-new-target', 0x180000, HIGH + 0x400000),
        ('new-low', 0x400000, HIGH + 0x400000),
        ('new-last-gdt', 0x5defb8, HIGH + 0x5defff),
        ('gdt-after-last', 0x5defc0, HIGH + 0x100000),
        ('gdt-unaligned', 0x5defb9, HIGH + 0x100000),
        ('target-at-limit', 0x180000, HIGH + 0x5df000),
        ('root-below-kernel', 0x80000, HIGH + 0x100000),
        ('target-below-kernel', 0x180000, HIGH + 0xfffff),
        ('target-low-alias', 0x180000, 0x100000),
    ):
        add('setup-' + label, SETUP, root, target)
    for name, address in (('dma', 0x5e0000), ('context', 0x5f0000), ('user-window', 0x600000)):
        add('setup-' + name + '-root', SETUP, address, HIGH + 0x100000)
        add('setup-' + name + '-target', SETUP, 0x180000, HIGH + address)
    for mode, name in ((1, 'if'), (2, 'stale'), (3, 'words')):
        add('setup-' + name, SETUP, 0x180000, HIGH + 0x100000, mode=mode)
    return rows


def expected(row, limit):
    kind, root, target, stack, mode = row['arguments']
    if kind == GS:
        valid = (0x100000 <= root <= limit - 16 and root % 16 == 0
                 and 0x100000 <= target < limit and 0x140000 <= stack <= limit
                 and stack % 16 == 0 and (root + 16 <= stack - 262144 or stack <= root))
        payload = struct.pack('<2Q', target, stack) + b'\xa5' * 56
    else:
        valid = (0x100000 <= root <= limit - 72 and root % 8 == 0
                 and HIGH + 0x100000 <= target < HIGH + limit)
        payload = GDT
    if mode == 3:
        payload = bytearray(payload); payload[8] ^= 8; payload = bytes(payload)
    status = 16 if mode == 1 else 6 if not valid or mode == 3 else 9 if mode == 2 else 0
    msrs = [0, 0, 0x12340 if mode == 2 and kind == SETUP else 0, 0xd00, 0,
            0x12340 if mode == 2 and kind == GS else 0]
    if status == 0:
        if kind == GS:
            msrs[5] = root
        else:
            msrs[:4] = [0x0030000800000000, 0x47700, target, 0xd01]
    return status, msrs, b'\xa5' * 16 + payload + b'\xa5' * 16


def image_binding(objects, linked, converted):
    rows, first = [], None
    for width, data in ((64, linked), (32, converted)):
        parsed = elf(data)
        assert parsed['bits'] == width and parsed['kind'] == 2
        symbols = parsed['symbols']
        assert parsed['entry'] == symbols['_start']['value']
        allocated = {n: (r['address'], r['size'], r['flags'], r['type'], r['data'])
                     for n, r in parsed['sections'].items() if r['flags'] & 2}
        if first is not None:
            assert first == allocated
        first = allocated
        loads = [row for row in parsed['segments'] if row['type'] == 1]
        assert len(loads) == 2
        assert [(x['physical'], x['flags']) for x in loads] == [(0x100000, 5), (0x700000, 6)]
        assert all(x['address'] == x['physical'] for x in loads)
        assert loads[0]['physical'] + loads[0]['memory_bytes'] < 0x120000
        assert loads[1]['physical'] + loads[1]['memory_bytes'] < 0x740000
        owners = {}
        for kind, record in objects.items():
            obj = elf(Path(record['path']).read_bytes()); symbol = record['export']
            text = obj['sections']['.text']['data']
            assert all(not r['size'] for r in obj['sections'].values() if r['type'] in (4, 9))
            base = symbols[symbol]['value'] - obj['symbols'][symbol]['value']
            assert support.section_bytes_at(parsed, base, len(text)) == text
            call, after = (symbols[kind + '_' + part]['value'] for part in ('call_site', 'call_return'))
            code = support.section_bytes_at(parsed, call, 5)
            assert after == call + 5 and code[0] == 0xe8
            assert after + struct.unpack_from('<i', code, 1)[0] == symbols[symbol]['value']
            owners[kind] = dict(object_sha256=record['object_sha256'], text_sha256=sha(text),
                                text_bytes=len(text), loaded_text_base=base, direct_call_site=call)
        rows.append(dict(bits=width, image_sha256=sha(data), native=owners,
                         all_native_text_and_elf_conversion_bytes_compared=True))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    for name, value in vars(args).items():
        setattr(args, name, value.resolve())
    args.output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-arena-entry-boundaries.v1', status='FAIL',
                  runtime_qualified=False, full_linux_acceptance='HOLD', results=[], commands=[],
                  default_runtime_execution_claimed=False, host_privileged_executions=0)
    def save():
        (args.output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    def run(directory, name, argv, accepted=(0,)):
        argv = list(map(str, argv))
        result = subprocess.run(argv, cwd=directory, capture_output=True,
                                env=dict(os.environ, LC_ALL='C'), timeout=30)
        streams = {}
        for key in ('stdout', 'stderr'):
            path = directory / (name + '.' + key); path.write_bytes(getattr(result, key))
            streams[key] = identity(path)
        row = dict(argv=argv, cwd=str(directory), returncode=result.returncode, **streams)
        report['commands'].append(row); save()
        assert result.returncode in accepted, (name, result.returncode, result.stderr)
        return result.stdout
    try:
        frozen_report = identity(args.runtime_report)
        built = runtime.verify_runtime(args.runtime_report)
        sources = {str(p.relative_to(ROOT)): identity(p) for p in
                   set(runtime.source_paths()) | {BOOT, LINKER, Path(__file__).resolve(),
                                                  Path(support.__file__).resolve()}}
        for name, row in sources.items():
            path = args.output / 'inputs' / name; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(Path(row['path']).read_bytes())
        tools = {name: identity(shutil.which(name)) for name in ('cc', 'ld', 'nm', 'objcopy')}
        tools.update(python=identity(sys.executable), qemu=identity(args.qemu), qemu_binary=identity(args.qemu_binary))
        assert tools['qemu_binary']['sha256'] == QEMU_SHA256
        original = {key: built['native']['standalone'][key] for key in ('gs', 'setup')}
        compiler = Path(original['gs']['compiler']['path'])
        assert identity(compiler) == original['gs']['compiler'] == original['setup']['compiler']
        qualification = native.kernel.validate_compiler(compiler.parent)
        report.update(runtime_report=frozen_report, runtime_image=built['executable']['image'],
                      source_inputs=sources, tools=tools, compiler=identity(compiler),
                      compiler_qualification=qualification, layout=layout.binding(),
                      arguments_contain_expected_results=False)
        rows = cases(); payload = b''.join(struct.pack('<5Q', *row['arguments']) for row in rows)
        report['cases'] = rows; save()
        for profile, limit in ((layout.LEGACY_PROFILE, 0x400000), (layout.ARENA_PROFILE, 0x5df000)):
            directory = args.output / profile; directory.mkdir()
            (directory / 'cases.bin').write_bytes(payload)
            objects = original if profile == layout.ARENA_PROFILE else {
                key: native._compile_standalone(directory / key, layout.terminal_source(key, profile),
                    compiler, 'native_vfs_syscall_' + key if key == 'gs' else 'native_syscall_setup',
                    {name: row['path'] for name, row in tools.items()}) for key in ('gs', 'setup')}
            for key, row in objects.items():
                assert Path(row['source']['path']).read_bytes() == layout.terminal_source(key, profile)
            observer, linked, image = (directory / name for name in ('collector.o', 'guest.elf', 'guest32.elf'))
            run(directory, 'assemble', [tools['cc']['path'], '-c', '-m64', '-nostdlib', '-fno-pie',
                '-DCASE_COUNT=' + str(len(rows)), BOOT, '-o', observer])
            run(directory, 'link', [tools['ld']['path'], '-nostdlib', '-z', 'noexecstack', '-z',
                'max-page-size=0x1000', '-T', LINKER, '-o', linked, observer, *(row['path'] for row in objects.values())])
            run(directory, 'convert', [tools['objcopy']['path'], '-O', 'elf32-i386', linked, image])
            binding = image_binding(objects, linked.read_bytes(), image.read_bytes())
            symbols = elf(linked.read_bytes())['symbols']
            for board in ('pc', 'q35'):
                raw = run(directory, board, [args.qemu, '-machine', board, '-cpu', 'qemu64', '-smp', '1',
                    '-m', '32M', '-accel', 'tcg', '-display', 'none', '-serial', 'none', '-monitor', 'none',
                    '-no-reboot', '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-debugcon', 'stdio',
                    '-global', 'isa-debugcon.iobase=0xe9', '-kernel', image], accepted=(33,))
                assert len(raw) == 16 + len(rows) * STRIDE
                assert raw[:8] == b'HKEA0001' and struct.unpack_from('<Q', raw, 8)[0] == len(rows)
                observations = []
                for index, row in enumerate(rows):
                    data = raw[16 + index * STRIDE:16 + (index + 1) * STRIDE]
                    words = struct.unpack_from('<20Q', data)
                    status, msrs, memory = expected(row, limit)
                    assert list(words[:5]) == row['arguments']
                    assert words[5] == status, (profile, row['label'], words[5], status)
                    assert words[6] & 512 == (512 if row['arguments'][4] == 1 else 0)
                    assert words[7] == symbols['stack_top']['value']
                    assert list(words[8:14]) == msrs, (profile, row['label'], words[8:14], msrs)
                    assert words[14:] == (0x1032547698badcfe, 0x0123456789abcdef,
                        symbols['cases']['value'] + index * 40, symbols['records']['value'] + index * STRIDE,
                        index, 0xaa55aa55aa55aa55)
                    assert data[160:] == memory
                    observations.append(dict(label=row['label'], native_status=status, msrs=msrs,
                                             complete_subject_and_guard_bytes=len(memory)))
                report['results'].append(dict(profile=profile, board=board, status='PASS',
                    native_calls=len(rows), raw_sha256=sha(raw), raw_bytes=len(raw),
                    image=identity(image), native_objects={k: identity(v['path']) for k, v in objects.items()},
                    image_binding=binding, observations=observations))
                save()
        assert identity(args.runtime_report) == frozen_report
        assert native.kernel.validate_compiler(compiler.parent) == qualification
        assert identity(compiler) == report['compiler']
        assert {k: identity(v['path']) for k, v in tools.items()} == tools
        for name, row in sources.items():
            assert identity(row['path']) == row
            snapshot = args.output / 'inputs' / name
            assert (snapshot.stat().st_size, sha(snapshot.read_bytes())) == (row['bytes'], row['sha256'])
        runtime.verify_runtime(built)
        report.update(status='PASS', boots=len(report['results']),
            native_calls=sum(row['native_calls'] for row in report['results']),
            same_arena_owner_objects_as_default_runtime=True, all_inputs_tools_reports_reread=True,
            observed_registers=['rbx', 'rbp', 'r12', 'r13', 'r14', 'r15', 'rsp', 'IF'],
            bounded_owner_contract_qualified=True)
    except BaseException as error:
        report.update(status='FAIL', bounded_owner_contract_qualified=False, error=repr(error))
        raise
    finally:
        save()
    print(json.dumps({k: report[k] for k in ('status', 'boots', 'native_calls')}))


if __name__ == '__main__':
    main()
