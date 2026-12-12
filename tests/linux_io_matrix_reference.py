#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe scalar I/O matrices on the explicitly selected pinned Linux VM.

Only syscall inputs and initial bytes enter the collector. Native HIA results
and all equality assertions stay in the existing host campaign. The collector
records every changed user byte and the complete final file, so the original
whole-page, file, status-flag and shared-cursor comparisons remain possible.
"""
from __future__ import annotations

import gzip
import json
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys

import linux_vfs_exec_reference as selection
import linux_shmem_exec_reference as common

ROOT = Path(__file__).resolve().parents[1]
C_SOURCE = ROOT / 'tests/linux_reference/io_matrix_init.c'
LIMIT, U64 = 4096, (1 << 64) - 1
FIELDS = ('nr', 'mode', 'append', 'cursor', 'logical_fd', 'address', 'count',
          'offset', 'mapped_offset', 'backing_bytes')
configured = selection.configured
sha, signed, tool_identity = common.sha, common.signed, common.tool_identity


def source_paths():
    return common.source_paths() | {C_SOURCE, Path(__file__).resolve(), Path(selection.__file__).resolve()}


def values(case):
    assert set(case) == set(FIELDS[:-1]) | {'backing'}
    words = [case[name] for name in FIELDS[:-1]] + [len(case['backing'])]
    assert all(isinstance(value, int) and 0 <= value <= U64 for value in words)
    nr, mode, append, cursor, fd, address, count, offset, mapped, size = words
    assert nr in (0, 1, 17, 18) and mode in (1, 2, 3) and append in (0, 1024)
    assert cursor < 1 << 63 and (fd == U64 or fd & 0xffffffff == 0)
    assert count <= LIMIT and size <= LIMIT
    assert mapped == U64 or mapped < LIMIT and mapped + count <= LIMIT
    assert isinstance(case['backing'], bytes)
    return words


def pack(cases, page):
    assert isinstance(page, bytes) and len(page) == LIMIT and 0 < len(cases) <= 10000
    data = bytearray(struct.pack('<8s4Q', b'LIO734I1', 1, len(cases), 80, LIMIT) + page)
    for case in cases:
        data += struct.pack('<10Q', *values(case)) + case['backing']
    return bytes(data)


def user_bytes(row, page):
    result = bytearray(page)
    for offset, byte in row['user_changes']:
        result[offset] = byte
    result = bytes(result)
    assert sha(result) == row['user_sha256']
    return result


def decode(raw, cases, page, qualification):
    assert raw[:8] == b'LIO734O1' and raw[-8:] == b'LIOEND01'
    assert struct.unpack_from('<5Q', raw, 8) == (1, len(cases), 80, 168, 936)
    identity = raw[48:984]
    assert len(identity) == 936
    pid, ecx, eax, command_bytes = struct.unpack_from('<4Q', identity)
    assert pid == 1 and not ecx & (1 << 16) and (eax >> 8) & 255 == 48
    uts = identity[32:424]
    uname = {name: uts[index * 65:(index + 1) * 65].split(b'\0', 1)[0].decode()
             for index, name in enumerate(('sysname', 'nodename', 'release', 'version', 'machine', 'domainname'))}
    assert uname['sysname'] == 'Linux' and uname['machine'] == 'x86_64'
    assert uname['release'] == qualification['kernel_release']
    assert command_bytes < 512 and not any(identity[424 + command_bytes:])
    command = identity[424:424 + command_bytes].decode().strip()
    assert 'no5lvl' in command.split()
    rows, at = [], 984
    for phase, case in enumerate(cases):
        words = struct.unpack_from('<21Q', raw, at)
        at += 168
        assert words[0] == phase and list(words[1:11]) == values(case)
        result, fd, address, cursor, alias, flags, size, read_size, changed, filesystem = words[11:]
        assert changed <= LIMIT and filesystem == common.TMPFS_MAGIC
        assert 0 <= signed(size) <= LIMIT and read_size == size
        assert flags & (3 | 1024) == (case['mode'] - 1) | case['append']
        if case['logical_fd'] == U64:
            assert fd == U64
        else:
            assert fd & 0xffffffff00000000 == case['logical_fd']
        if case['mapped_offset'] == U64:
            assert address == case['address']
        else:
            assert 0 < address < (1 << 47) - LIMIT
        changes, after, previous = [], bytearray(page), -1
        for _ in range(changed):
            entry = struct.unpack_from('<I', raw, at)[0]
            at += 4
            offset, byte = entry & 65535, entry >> 16
            assert previous < offset < LIMIT and byte <= 255 and byte != page[offset]
            previous = offset
            after[offset] = byte
            changes.append([offset, byte])
        file_bytes = raw[at:at + read_size]
        assert len(file_bytes) == read_size
        at += read_size
        rows.append(dict(phase=phase, result=signed(result), actual_fd=fd, actual_address=address,
                         cursor=signed(cursor), alias_cursor=signed(alias), flags=signed(flags),
                         file_size=size, file_hex=file_bytes.hex(), file_sha256=sha(file_bytes),
                         user_changes=changes, user_sha256=sha(bytes(after)), filesystem=filesystem))
    assert at == len(raw) - 8, 'unparsed or missing collector bytes'
    return dict(environment=dict(pid=pid, kernel=uname, cmdline=command, actual_virtual_address_bits=48,
                                 actual_la57_capability=False, no5lvl_observed=True,
                                 every_file_is_memfd_shmem=True), rows=rows)


def build_init(output, packed):
    compiler = Path(shutil.which('gcc')).resolve()
    init = output / 'init'
    argv = [compiler, '-std=c11', '-Os', '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
            '-fno-tree-loop-distribute-patterns', '-fno-strict-aliasing', '-fno-pie', '-no-pie',
            '-nostdlib', '-static', '-Wl,--build-id=none', '-Wl,-e,_start', C_SOURCE, '-o', init]
    process = common.command(argv)
    (output / 'compile.stdout').write_bytes(process.stdout)
    (output / 'compile.stderr').write_bytes(process.stderr)
    assert not common.command(['nm', '-u', init]).stdout.strip()
    assert b'INTERP' not in common.command(['readelf', '-l', init]).stdout
    guard = subprocess.run([str(init)], capture_output=True, timeout=5)
    assert guard.returncode == 78 and not guard.stdout and not guard.stderr
    entries = [(name, stat.S_IFDIR | 0o755, b'', 0, 0) for name in ('dev', 'proc')]
    entries.extend((('dev/console', stat.S_IFCHR | 0o600, b'', 5, 1),
                    ('init', stat.S_IFREG | 0o755, init.read_bytes(), 0, 0),
                    ('inputs.bin', stat.S_IFREG | 0o400, packed, 0, 0)))
    initrd = output / 'initramfs.cpio.gz'
    initrd.write_bytes(gzip.compress(common.newc(entries), mtime=0))
    return initrd, dict(command=list(map(str, argv)), compiler=tool_identity(compiler),
                        init_sha256=sha(init.read_bytes()), initramfs_sha256=sha(initrd.read_bytes()),
                        host_guard_exit=78, guest_expected_results=False)


def collect(cases, page, path):
    """Execute the same complete matrix on PC and Q35; return actual observations."""
    configurations = selection.configurations()
    path = Path(path).resolve()
    path.mkdir(parents=True, exist_ok=False)
    packed = pack(cases, page)
    (path / 'inputs.bin').write_bytes(packed)
    frozen = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(source_paths())}
    report = dict(schema='heptakernel.linux-scalar-io-matrix.v1', status='FAIL',
                  reference_only=True, full_linux_acceptance='HOLD', source_inputs=frozen,
                  guest_expected_results=False, input_sha256=sha(packed), cases_per_board=len(cases),
                  boards=[], native_results_compared_by_caller=True)
    try:
        for config in configurations:
            out = path / config.board
            out.mkdir()
            qualification = common.kernel_builder.validate_reference(config.kernel_build)
            tools = {name: tool_identity(p) for name, p in (
                ('python', Path(sys.executable)), ('qemu_launcher', config.qemu), ('qemu_binary', config.qemu_binary),
                *((name, Path(shutil.which(name))) for name in ('gcc', 'nm', 'readelf')))}
            assert config.qemu_binary.read_bytes()[:4] == b'\x7fELF'
            initrd, init = build_init(out, packed)
            assert init['compiler'] == tools['gcc']
            records = out / 'records.bin'
            argv = [str(config.qemu), '-machine', config.board, '-cpu', 'qemu64,la57=off',
                    '-m', '128M', '-smp', '1', '-accel', 'tcg', '-nodefaults', '-display', 'none',
                    '-serial', 'stdio', '-monitor', 'none', '-no-reboot',
                    '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x4',
                    '-chardev', 'file,id=records,path=' + str(records),
                    '-device', 'isa-debugcon,iobase=0xe8,chardev=records',
                    '-kernel', str(config.kernel), '-initrd', str(initrd),
                    '-append', 'console=ttyS0 panic=-1 rdinit=/init no5lvl']
            board = dict(board=config.board, status='FAIL', command=argv, kernel_qualification=qualification,
                         init=init, tools=tools, cases=len(cases), record_path=str(records))
            report['boards'].append(board)
            try:
                process = subprocess.run(argv, capture_output=True, timeout=90)
                (out / 'stdout').write_bytes(process.stdout)
                (out / 'stderr').write_bytes(process.stderr)
                board['exit'] = process.returncode
                assert process.returncode == 33, (config.board, process.returncode, process.stdout[-3000:], process.stderr)
                assert process.stdout.count(b'HEPTAKERNEL_LINUX_IO_MATRIX COMPLETE') == 1
                board.update(decode(records.read_bytes(), cases, page, qualification))
                assert (path / 'inputs.bin').read_bytes() == packed
                assert sha((out / 'init').read_bytes()) == init['init_sha256']
                assert sha(initrd.read_bytes()) == init['initramfs_sha256']
                assert tools == {name: tool_identity(row['path']) for name, row in tools.items()}
                assert qualification == common.kernel_builder.validate_reference(config.kernel_build)
                board.update(status='COMPLETE', records_sha256=sha(records.read_bytes()),
                             records_bytes=records.stat().st_size, source_and_tool_inputs_reread=True)
            except subprocess.TimeoutExpired as error:
                (out / 'stdout').write_bytes(error.stdout or b'')
                (out / 'stderr').write_bytes(error.stderr or b'')
                board['timeout'] = True
                raise
        assert frozen == {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(source_paths())}
        report.update(status='COMPLETE', actual_linux_io_calls=len(cases) * len(configurations),
                      source_and_tool_inputs_reread=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        (path / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report
