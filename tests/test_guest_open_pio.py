#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Raw Linux interleaving oracle and source-bound, actual CPL3 positional I/O."""
import ctypes as C
import errno
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_guest_open_pio import CASES, PREFIX, verify_linked
from guest_open_pio_scenario import (SCENARIO, POLICY_EXCLUDED, PATHS, abi, advance,
    FINAL_ALPHA, FINAL_BETA_LINUX)
from test_guest_open_pio_native import Model
from test_guest_fcntl import verify_trace

MASK = (1 << 64) - 1
FRAMES = {'ok': 94, 'omit-read-copy': 4, 'omit-inode-copy': 8,
          'ignore-pwrite-append': 19, 'skip-pwrite-byte': 7, 'skip-pread-byte': 5,
          'ignore-pread-offset': 5, 'range-shortcut': 35, 'io-tail': 7,
          'io-reply': 5, 'inode-epoch': 5, 'ofd-epoch': 5,
          'effective-offset': 5, 'request-offset': 5, 'corrupt-r10': 1}
LATE_REFUSALS = {'skip-pwrite-byte', 'skip-pread-byte', 'ignore-pread-offset',
                 'io-tail', 'io-reply', 'inode-epoch', 'ofd-epoch', 'effective-offset', 'request-offset'}


def append_probe(raw, directory):
    """Measure Linux O_APPEND+pwrite64, including offset validation, each run."""
    history = []; name = Path(directory) / 'append-probe'
    pathname = C.create_string_buffer(os.fsencode(name))
    for append in (False, True):
        for offset, count in ((0, 2), (3, 2), (8192, 2), ((1 << 63) - 1, 1),
                              ((1 << 63) - 2, 4), (-1, 2), (-1, 0), ((1 << 63) - 1, 0)):
            name.write_bytes(b'abcdef')
            fd = raw(257, -100, C.addressof(pathname), 2 | (1024 if append else 0), 0)
            assert fd >= 0 and raw(8, fd, 2, 0) == 2
            user = C.create_string_buffer(b'XYZW', 4)
            result = raw(18, fd, C.addressof(user) if count else 0, count, offset)
            cursor = raw(8, fd, 0, 1); assert raw(3, fd) == 0
            data = name.read_bytes()
            invalid = offset < 0 or offset + count > (1 << 63) - 1
            expected = -22 if invalid else count
            wanted = bytearray(b'abcdef')
            effective = len(wanted) if append else offset
            if expected > 0:
                if effective > len(wanted): wanted.extend(bytes(effective - len(wanted)))
                wanted[effective:effective + count] = b'XYZW'[:count]
            assert result == expected and cursor == 2 and data == wanted
            assert user.raw == b'XYZW'
            history.append({'append': append, 'raw_syscall': 18, 'offset': offset, 'count': count,
                            'result': result, 'cursor_before': 2, 'cursor_after': cursor,
                            'size_after': len(data), 'bytes_sha256': hashlib.sha256(data).hexdigest(),
                            'prefix_hex': data[:16].hex(), 'tail_hex': data[-16:].hex()})
    ordering = []
    for nr in (17, 18):
        for offset, count, expected in ((-1, 0, -22), (-1, 1, -22), ((1 << 63) - 1, 1, -9), (0, 1, -9)):
            actual = raw(nr, -1, 0, count, offset); assert actual == expected
            ordering.append({'syscall': nr, 'fd': -1, 'offset': offset, 'count': count, 'result': actual})
    name.unlink()
    return {'status': 'PASS', 'observations': history, 'invalid_fd_error_order': ordering,
            'result': 'O_APPEND pwrite64 uses current EOF after valid offset checks, and preserves the OFD cursor'}


def linux_child(directory):
    assert sys.platform == 'linux' and os.uname().machine == 'x86_64'
    syscall = C.CDLL(None, use_errno=True).syscall; syscall.restype = C.c_long
    def raw(nr, *args):
        C.set_errno(0)
        result = syscall(C.c_long(nr), *(C.c_ulonglong(x & MASK) for x in args))
        return -C.get_errno() if result == -1 else result
    def mapped(fd):
        low = fd & 0xffffffff
        return (fd & ~0xffffffff) | (32 + low if low < 8 else 0xffffffff)
    measured = append_probe(raw, directory)
    old_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    assert old_limit[1] == resource.RLIM_INFINITY or old_limit[1] >= 40
    for fd in range(3, 40): assert raw(72, fd, 1, 0) == -errno.EBADF, ('inherited fd', fd)
    buffer = C.create_string_buffer(b'Z' * 4096, 4096); address = C.addressof(buffer)
    for name, pointer in PATHS.items(): C.memmove(address + pointer - 0x600000, name.encode() + b'\0', len(name) + 1)
    os.chdir(directory)
    reserve = os.open('/dev/null', os.O_RDWR)
    for fd in range(3, 32): os.dup2(reserve, fd)
    resource.setrlimit(resource.RLIMIT_NOFILE, (40, old_limit[1]))
    history = []; model = Model()
    try:
        for phase, case in enumerate(SCENARIO):
            if phase in POLICY_EXCLUDED: continue
            nr, fd, pointer, count, offset, expected = abi(case); kind = case[0]
            if nr in (0, 1, 17, 18): C.memset(address + 256, 0x5a, 3840)
            if kind in ('write', 'pwrite'): C.memmove(address + 256, case[2], len(case[2]))
            before = buffer.raw
            if nr == 257:
                pathname = C.create_string_buffer(os.fsencode(case[2]))
                got = raw(257, fd, C.addressof(pathname), count, offset)
                result = got - 32 if got >= 0 else got
            elif nr in (32, 3):
                got = raw(nr, mapped(fd)); result = got - 32 if got >= 0 and nr == 32 else got
            elif nr == 72: result = raw(nr, mapped(fd), 1, 0)
            else:
                actual_pointer = address + pointer - 0x600000 if 0x600000 <= pointer < 0x601000 else pointer
                result = raw(nr, mapped(fd), actual_pointer, count, offset)
            want = bytearray(before)
            if kind in ('read', 'pread'):
                payload = case[3] if kind == 'read' else case[4]
                want[256:256 + len(payload)] = payload
            assert result == expected and buffer.raw == bytes(want), (phase, kind, result, expected)
            advance(model, phase, case)
            observed = {}
            for i, (_, obj, clo) in enumerate(model.fds):
                cursor = raw(8, 32 + i, 0, 1); flags = raw(72, 32 + i, 1, 0)
                if obj is None: assert cursor == flags == -errno.EBADF, (phase, i, cursor, flags)
                else:
                    desc = model.ofds[obj]
                    assert cursor == desc[2] and flags == int(clo), (phase, i, cursor, desc[2], flags, clo)
                    status = raw(72, 32 + i, 3, 0)
                    assert status & 1027 == desc[4] | (desc[3] - 1), (phase, i, status, desc)
                observed[str(i)] = {'cursor': cursor, 'cloexec': flags}
            for name, inode in zip(('alpha', 'beta'), model.inodes):
                assert Path(name).read_bytes() == inode[2][:inode[1]], (phase, name)
            history.append({'phase': phase, 'syscall': nr, 'offset': offset if nr in (17, 18) else None,
                            'result': result, 'live_slots': observed,
                            'user_page_sha256': hashlib.sha256(buffer.raw).hexdigest()})
        assert all(raw(72, fd, 1, 0) == -errno.EBADF for fd in range(32, 40))
        for name, expected in (('alpha', FINAL_ALPHA), ('beta', FINAL_BETA_LINUX)):
            pathname = C.create_string_buffer(os.fsencode(name))
            fd = raw(257, -100, C.addressof(pathname), 0, 0)
            assert fd == 32 and raw(0, fd, address, 4096) == len(expected)
            assert buffer.raw[:len(expected)] == expected and raw(3, fd) == 0
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, old_limit)
        for fd in range(3, 40): raw(3, fd)
    print(json.dumps({'status': 'PASS', 'matching_raw_syscall_calls': len(history), 'guest_call_count': len(SCENARIO),
        'descriptor_mapping': {str(i): 32 + i for i in range(8)}, 'linux_limit': 40,
        'linux_uname': dict(zip(('system', 'node', 'release', 'version', 'machine'), os.uname())),
        'append_pwrite_probe': measured, 'excluded_policy_phases': POLICY_EXCLUDED, 'history': history,
        'all_cursors_and_cloexec_checked_after_every_call': True, 'all_open_slots_closed': True,
        'canonical_bytes_checked_after_every_call': True, 'full_linux_acceptance': 'HOLD'}, sort_keys=True))


def linux_reference(path):
    with tempfile.TemporaryDirectory(prefix='hepta-guest-open-pio-') as tmp:
        directory = Path(tmp)
        (directory / 'alpha').write_bytes(b'abcdef'); (directory / 'beta').write_bytes(b'UVWXYZ')
        result = subprocess.run([sys.executable, '-I', '-S', '-B', __file__, '--linux-child', tmp],
                                capture_output=True, text=True, timeout=20)
        assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report['matching_raw_syscall_calls'] == len(SCENARIO) - len(POLICY_EXCLUDED)
    path.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


def main(qemu):
    os.chdir(Path(__file__).resolve().parents[1]); build = Path('build')
    manifest = json.loads((build / f'{PREFIX}-build-report.json').read_text())
    def source_identity():
        for filename, digest in manifest['inputs'].items():
            assert hashlib.sha256(Path(filename).read_bytes()).hexdigest() == digest, filename
    source_identity()
    for record in manifest['cases'].values():
        for obj in record['objects'].values():
            for filename, digest in ((obj['object'], obj['object_sha256']), (obj['source'], obj['source_sha256'])):
                assert hashlib.sha256(Path(filename).read_bytes()).hexdigest() == digest, filename
    for filename, digest in manifest['fixture_state'].items():
        assert hashlib.sha256((build / filename).read_bytes()).hexdigest() == digest, filename
    linux = linux_reference(build / f'{PREFIX}-linux-oracle.json'); observations = []
    for case in CASES:
        record = manifest['cases'][case]; elf, image = Path(record['elf']), Path(record['image'])
        assert hashlib.sha256(elf.read_bytes()).hexdigest() == record['elf_sha256']
        assert hashlib.sha256(image.read_bytes()).hexdigest() == record['image_sha256']
        verify_linked(elf, image, record['objects'])
        for machine in ('pc', 'q35'):
            trace = build / f'{PREFIX}-{machine}-{case}.trace'
            command = [qemu, '-accel', 'tcg', '-machine', machine, '-cpu', 'max', '-m', '128M',
                '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-no-reboot',
                '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', str(image), '-d', 'int', '-D', str(trace)]
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15, check=False)
            log = build / f'{PREFIX}-{machine}-{case}.log'; log.write_bytes(result.stdout)
            expected_exit = 45 if case == 'ok' else 35
            marker = (b'HIA CPL3 OPEN POSITIONAL SHARED INODES PRESERVED CURSORS PASS' if case == 'ok'
                      else b'HIA GUEST OPEN USER MISMATCH')
            lines = result.stdout.splitlines()
            markers = [line for line in lines if line.startswith((b'HIA CPL3 OPEN ', b'HIA GUEST OPEN '))
                and line not in (b'HIA GUEST OPEN FRAME ADMITTED', b'HIA GUEST OPEN REFUSED UNCHANGED')]
            prior = len(SCENARIO) if case == 'ok' else FRAMES[case] - 1
            refusals = sum(abi(row)[-1] < 0 for row in SCENARIO[:prior]) + int(case in LATE_REFUSALS)
            assert (result.returncode == expected_exit and markers == [marker]
                and lines.count(b'HIA GUEST OPEN FRAME ADMITTED') == FRAMES[case]
                and lines.count(b'HIA GUEST OPEN REFUSED UNCHANGED') == refusals), (
                    machine, case, result.returncode, FRAMES[case], refusals, result.stdout)
            rip = record['user_ok_rip' if case == 'ok' else 'user_bad_rip']; events = verify_trace(trace, rip)
            observations.append({'machine': machine, 'case': case, 'command': command, 'exit_code': result.returncode,
                'admitted_frames': FRAMES[case], 'unchanged_full_state_and_user_page_refusals': refusals,
                'late_corruption_refused': case in LATE_REFUSALS, 'cpl3_events': events,
                'image_sha256': record['image_sha256'], 'log_sha256': hashlib.sha256(log.read_bytes()).hexdigest(),
                'trace_sha256': hashlib.sha256(trace.read_bytes()).hexdigest()})
            print(f'{machine}/{case}: exit {expected_exit}; frames {FRAMES[case]}; refusals {refusals}; CPL3 UD2 {rip:#x}')
    source_identity()
    report = {'status': 'PASS', 'scope': 'bounded dynamic-owner pread64/pwrite64 through actual CPL3',
        'linux_matching_raw_syscall_calls': linux['matching_raw_syscall_calls'], 'guest_syscall_sites': len(SCENARIO),
        'linux_append_probe_cases': len(linux['append_pwrite_probe']['observations']),
        'native_objects_bound_per_image': len(manifest['cases']['ok']['objects']), 'qemu_runs': observations,
        'all_target_code_hia': False, 'full_linux_acceptance': 'HOLD'}
    (build / f'{PREFIX}-report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    if sys.argv[1] == '--linux-child': linux_child(sys.argv[2])
    else: main(sys.argv[1])
