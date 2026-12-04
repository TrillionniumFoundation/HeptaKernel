#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real Linux openat/dup/close oracle and byte-bound actual CPL3 observations."""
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
from build_guest_open import CASES, verify_linked
from guest_open_scenario import SCENARIO, POLICY_EXCLUDED, abi
from test_guest_fcntl import verify_trace

MASK = (1 << 64) - 1
FRAMES = {'ok': 77, 'omit-read-copy': 7, 'omit-inode-copy': 10, 'ignore-append': 18,
          'reset-dup-cursor': 20, 'ignore-name-byte': 31, 'ignore-cloexec': 2, 'range-shortcut': 39,
          'metadata-tail': 1, 'metadata-reply': 4, 'io-tail': 9, 'io-payload': 7,
          'inode-epoch': 7, 'corrupt-r10': 1}
LATE_REFUSALS = {'ignore-append', 'metadata-tail', 'metadata-reply', 'io-tail', 'io-payload', 'inode-epoch'}


def linux_child(directory):
    """Own child reserves 0..31; real lowest-slot allocation then yields 32..39."""
    assert sys.platform == 'linux' and os.uname().machine == 'x86_64'
    syscall = C.CDLL(None, use_errno=True).syscall; syscall.restype = C.c_long
    def raw(nr, *args):
        C.set_errno(0)
        result = syscall(C.c_long(nr), *(C.c_ulonglong(x & MASK) for x in args))
        return -C.get_errno() if result == -1 else result
    def mapped(fd):
        low = fd & 0xffffffff
        return (fd & ~0xffffffff) | (32 + low if low < 8 else 0xffffffff)
    old_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    assert old_limit[1] == resource.RLIM_INFINITY or old_limit[1] >= 40
    for fd in range(3, 40): assert raw(72, fd, 1, 0) == -errno.EBADF, ('unexpected inherited fd', fd)
    buffer = C.create_string_buffer(b'Z' * 4096, 4096); address = C.addressof(buffer)
    os.chdir(directory)
    reserve = os.open('/dev/null', os.O_RDWR)
    for fd in range(3, 32): os.dup2(reserve, fd)
    resource.setrlimit(resource.RLIMIT_NOFILE, (40, old_limit[1]))
    history = []
    try:
        for phase, case in enumerate(SCENARIO):
            if phase in POLICY_EXCLUDED: continue
            nr, fd, pointer, count, expected = abi(case); kind = case[0]
            C.memset(address, 0x5a, 4096)
            if kind == 'write': C.memmove(address + 256, case[2], len(case[2]))
            before = buffer.raw
            if nr == 257:
                if kind == 'open':
                    name = case[2]
                    path = os.fsencode(str(Path(directory) / name[1:]) if name.startswith('/') else name)
                    pathname = C.create_string_buffer(path); pointer = C.addressof(pathname)
                got = raw(257, fd, pointer, count, 0)
                result = got - 32 if got >= 0 else got
            elif nr in (32, 3):
                got = raw(nr, mapped(fd)); result = got - 32 if got >= 0 and nr == 32 else got
            elif nr == 72: result = raw(nr, mapped(fd), 1, 0)
            elif nr in (0, 1):
                pointer = 0 if pointer == 0 else address + pointer - 0x600000
                result = raw(nr, mapped(fd), pointer, count)
            else: result = raw(nr, 0, 0, 0)
            want = bytearray(before)
            if kind == 'read': want[256:256 + len(case[3])] = case[3]
            assert result == expected and buffer.raw == bytes(want), (phase, kind, result, expected)
            observed = {str(i): {'cursor': raw(8, 32 + i, 0, 1), 'cloexec': raw(72, 32 + i, 1, 0)} for i in range(8)}
            history.append({'phase': phase, 'syscall': nr, 'result': result, 'live_slots': observed,
                            'user_page_sha256': hashlib.sha256(buffer.raw).hexdigest()})
        assert all(raw(72, fd, 1, 0) == -errno.EBADF for fd in range(32, 40))
        for name, expected in (('alpha', b'aXYZef++!?'), ('beta', b'xyWXYZ')):
            pathname = C.create_string_buffer(os.fsencode(name))
            fd = raw(257, -100, C.addressof(pathname), 0, 0)
            assert fd == 32 and raw(0, fd, address, 4096) == len(expected)
            assert buffer.raw[:len(expected)] == expected and raw(3, fd) == 0
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, old_limit)
        for fd in range(3, 40): raw(3, fd)
    print(json.dumps({'status': 'PASS', 'matching_raw_syscall_calls': len(history),
        'guest_call_count': len(SCENARIO), 'descriptor_mapping': {str(i): 32 + i for i in range(8)},
        'linux_limit': 40, 'reserved_low_descriptors': 32,
        'namespace_mapping': 'fixture root is private temporary directory; absolute paths preserve ignored dirfd behavior',
        'excluded_policy_phases': POLICY_EXCLUDED, 'history': history,
        'all_open_slots_closed': True, 'final_file_bytes_verified': True,
        'full_linux_acceptance': 'HOLD'}, sort_keys=True))


def linux_reference(path):
    with tempfile.TemporaryDirectory(prefix='hepta-guest-open-') as tmp:
        directory = Path(tmp)
        (directory / 'alpha').write_bytes(b'abcdef'); (directory / 'beta').write_bytes(b'UVWXYZ')
        result = subprocess.run([sys.executable, '-I', '-S', '-B', __file__, '--linux-child', tmp],
                                capture_output=True, text=True, check=True, timeout=15)
    report = json.loads(result.stdout)
    assert report['matching_raw_syscall_calls'] == len(SCENARIO) - len(POLICY_EXCLUDED)
    path.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


def main(qemu):
    os.chdir(Path(__file__).resolve().parents[1]); build = Path('build')
    manifest = json.loads((build / 'guest-open-build-report.json').read_text())
    for filename, digest in manifest['inputs'].items():
        assert hashlib.sha256(Path(filename).read_bytes()).hexdigest() == digest, filename
    for record in manifest['cases'].values():
        for obj in record['objects'].values():
            for filename, digest in ((obj['object'], obj['object_sha256']), (obj['source'], obj['source_sha256'])):
                assert hashlib.sha256(Path(filename).read_bytes()).hexdigest() == digest, filename
    for filename, digest in manifest['fixture_state'].items():
        assert hashlib.sha256((build / filename).read_bytes()).hexdigest() == digest, filename
    linux = linux_reference(build / 'guest-open-linux-oracle.json'); observations = []
    for case in CASES:
        record = manifest['cases'][case]; elf, image = Path(record['elf']), Path(record['image'])
        assert hashlib.sha256(elf.read_bytes()).hexdigest() == record['elf_sha256']
        assert hashlib.sha256(image.read_bytes()).hexdigest() == record['image_sha256']
        verify_linked(elf, image, record['objects'])
        for machine in ('pc', 'q35'):
            trace = build / f'guest-open-{machine}-{case}.trace'
            command = [qemu, '-accel', 'tcg', '-machine', machine, '-cpu', 'max', '-m', '128M',
                '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-no-reboot',
                '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', str(image), '-d', 'int', '-D', str(trace)]
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15, check=False)
            log = build / f'guest-open-{machine}-{case}.log'; log.write_bytes(result.stdout)
            expected_exit = 45 if case == 'ok' else 35
            marker = (b'HIA CPL3 OPEN SHARED INODES INDEPENDENT OFDS PASS' if case == 'ok' else b'HIA GUEST OPEN USER MISMATCH')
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
    report = {'status': 'PASS', 'scope': 'bounded native open-existing namespace, canonical inode bytes and dynamic OFD ownership through actual CPL3',
        'linux_matching_raw_syscall_calls': linux['matching_raw_syscall_calls'], 'guest_syscall_sites': len(SCENARIO),
        'native_objects_bound_per_image': len(manifest['cases']['ok']['objects']), 'qemu_runs': observations,
        'all_target_code_hia': False, 'full_linux_acceptance': 'HOLD'}
    (build / 'guest-open-report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    if sys.argv[1] == '--linux-child': linux_child(sys.argv[2])
    else: main(sys.argv[1])
