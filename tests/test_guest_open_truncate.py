#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Raw Linux mixed-I/O oracle and real CPL3 shared-inode ftruncate execution."""
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_guest_open_truncate import CASES, PREFIX, verify_linked
from guest_open_truncate_scenario import SCENARIO, POLICY_EXCLUDED, abi, advance, Model
from test_guest_fcntl import verify_trace

MASK = (1 << 64) - 1
FRAMES = {'ok': 61, 'omit-inode-size': 7, 'omit-inode-version': 61,
          'omit-zero-publication': 9, 'omit-native-zero': 6, 'reset-cursor': 6,
          'old-size': 6, 'inode-epoch': 6}
LATE_REFUSALS = {'omit-native-zero', 'reset-cursor', 'old-size', 'inode-epoch'}
KERNEL_REFUSALS = {'omit-inode-version'}


def linux_child():
    assert sys.platform == 'linux' and os.uname().machine == 'x86_64'
    syscall = C.CDLL(None, use_errno=True).syscall; syscall.restype = C.c_long
    def raw(nr, *args):
        C.set_errno(0)
        result = syscall(C.c_long(nr), *(C.c_ulonglong(x & MASK) for x in args))
        return -C.get_errno() if result == -1 else result
    masters = {name: os.memfd_create('heptakernel-ftruncate-' + name, os.MFD_CLOEXEC) for name in ('alpha', 'beta')}
    os.write(masters['alpha'], b'abcdef'); os.write(masters['beta'], b'UVWXYZ')
    handles = {}; buffer = C.create_string_buffer(b'Z' * 4096, 4096); address = C.addressof(buffer)
    model = Model(); history = []
    def mapped(fd):
        return (fd & ~0xffffffff) | handles.get(fd & 0xffffffff, 0xffffffff)
    try:
        for phase, case in enumerate(SCENARIO):
            nr, fd, arg, count, offset, expected = abi(case); kind = case[0]
            if phase in POLICY_EXCLUDED:
                assert kind == 'truncate' and arg == 4097 and expected == -27
                before_state = model.encode(); advance(model, phase, case)
                assert model.encode() == before_state
                continue
            if nr in (0, 1, 17, 18): C.memset(address, 0x5a, 4096)
            if kind in ('write', 'pwrite'): C.memmove(address, case[2], len(case[2]))
            before = buffer.raw
            if nr == 257:
                pathname = C.create_string_buffer(os.fsencode(f'/proc/self/fd/{masters[case[2]]}'))
                got = raw(257, fd, C.addressof(pathname), count, offset)
                if got >= 0:
                    assert expected >= 0 and expected not in handles
                    handles[expected] = got
                    result = expected
                else: result = got
            elif nr == 32:
                got = raw(32, mapped(fd))
                if got >= 0:
                    assert expected >= 0 and expected not in handles
                    handles[expected] = got; result = expected
                else: result = got
            elif nr == 3:
                result = raw(3, mapped(fd))
                if result == 0: del handles[fd & 0xffffffff]
            elif nr == 72: result = raw(72, mapped(fd), 1, 0)
            elif nr == 8: result = raw(8, mapped(fd), arg, count)
            elif nr == 77: result = raw(77, mapped(fd), arg)
            else: result = raw(nr, mapped(fd), address, count, offset)
            wanted = bytearray(before)
            if kind in ('read', 'pread'):
                payload = case[3] if kind == 'read' else case[4]
                wanted[:len(payload)] = payload
            assert result == expected and buffer.raw == bytes(wanted), (phase, kind, result, expected)
            advance(model, phase, case)
            cursors = {}
            for i, (_, obj, clo) in enumerate(model.fds):
                if obj is None:
                    assert i not in handles
                    continue
                desc = model.ofds[obj]; real = handles[i]
                cursor, flags, status = raw(8, real, 0, 1), raw(72, real, 1, 0), raw(72, real, 3, 0)
                assert cursor == desc[2] and flags == int(clo), (phase, i, cursor, desc[2], flags, clo)
                assert status & 1027 == desc[4] | (desc[3] - 1)
                cursors[str(i)] = {'cursor': cursor, 'cloexec': flags}
            for name, inode in zip(('alpha', 'beta'), model.inodes):
                assert os.pread(masters[name], 4097, 0) == bytes(inode[2][:inode[1]])
            history.append({'phase': phase, 'syscall': nr, 'result': result, 'live_slots': cursors,
                            'user_buffer_sha256': hashlib.sha256(buffer.raw).hexdigest()})
    finally:
        for handle in (*handles.values(), *masters.values()): os.close(handle)
    print(json.dumps({'status': 'PASS', 'matching_raw_syscall_calls': len(history),
        'truncate_calls': sum(row['syscall'] == 77 for row in history), 'history': history,
        'policy_excluded': POLICY_EXCLUDED,
        'all_cursors_cloexec_and_canonical_bytes_checked_after_every_call': True,
        'backing': 'two independent Linux memfd regular files; independent open descriptions use /proc/self/fd',
        'linux_release': os.uname().release, 'full_linux_acceptance': 'HOLD'}, sort_keys=True))


def linux_reference(path):
    result = subprocess.run([sys.executable, '-I', '-S', '-B', __file__, '--linux-child'],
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
            marker = (b'HIA CPL3 OPEN FTRUNCATE SHARED INODE CURSORS PASS' if case == 'ok' else
                      b'HIA GUEST OPEN STATE MISMATCH' if case in KERNEL_REFUSALS else b'HIA GUEST OPEN USER MISMATCH')
            lines = result.stdout.splitlines()
            if manifest.get('native_entry'):
                assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY') == 1, lines
            markers = [line for line in lines if line.startswith((b'HIA CPL3 OPEN ', b'HIA GUEST OPEN '))
                and line not in (b'HIA GUEST OPEN FRAME ADMITTED', b'HIA GUEST OPEN REFUSED UNCHANGED')]
            prior = len(SCENARIO) if case == 'ok' or case in KERNEL_REFUSALS else FRAMES[case] - 1
            refusals = sum(abi(row)[-1] < 0 for row in SCENARIO[:prior]) + int(case in LATE_REFUSALS)
            assert (result.returncode == expected_exit and markers == [marker]
                and lines.count(b'HIA GUEST OPEN FRAME ADMITTED') == FRAMES[case]
                and lines.count(b'HIA GUEST OPEN REFUSED UNCHANGED') == refusals), (
                    machine, case, result.returncode, FRAMES[case], refusals, result.stdout)
            if case in KERNEL_REFUSALS:
                events = verify_trace(trace, record['user_ok_rip']); observation = 'terminal CPL3 UD2 reached; supervisor final canonical-state observer rejected missing inode version'
            else:
                rip = record['user_ok_rip' if case == 'ok' else 'user_bad_rip']
                events = verify_trace(trace, rip); observation = 'exact terminal CPL3 UD2 frame'
            observations.append({'machine': machine, 'case': case, 'command': command, 'exit_code': result.returncode,
                'admitted_frames': FRAMES[case], 'unchanged_full_state_and_user_page_refusals': refusals,
                'observation': observation, 'cpl3_events': events,
                'image_sha256': record['image_sha256'], 'log_sha256': hashlib.sha256(log.read_bytes()).hexdigest(),
                'trace_sha256': hashlib.sha256(trace.read_bytes()).hexdigest()})
            print(f'{machine}/{case}: exit {expected_exit}; frames {FRAMES[case]}; refusals {refusals}; {observation}')
    source_identity()
    report = {'status': 'PASS', 'scope': 'native shared-inode ftruncate through actual CPL3; preserved shared and independent full-width OFD cursors',
        'linux_matching_raw_syscall_calls': linux['matching_raw_syscall_calls'], 'guest_syscall_sites': len(SCENARIO),
        'policy_excluded': POLICY_EXCLUDED, 'native_initial_entry': manifest.get('native_entry'),
        'native_objects_bound_per_image': len(manifest['cases']['ok']['objects']), 'qemu_runs': observations,
        'all_target_code_hia': False, 'full_linux_acceptance': 'HOLD'}
    (build / f'{PREFIX}-report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    if sys.argv[1] == '--linux-child': linux_child()
    else: main(sys.argv[1])
