#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual CPL3 vectored file I/O, full-frame/state records and Linux sequence."""
import argparse
from copy import deepcopy
import ctypes as C
import json
import mmap
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from build_guest_open import sha, symbols
from build_guest_open_iov import CASES, PREFIX, verify_linked
from guest_open_iov_scenario import (BASE, LINUX_PREFIX, Model, SCENARIO, abi,
                                    advance, before_page, observations)
from test_guest_native_vfs_return import SEEDS, trace_events
from test_x86_user_return_frame import CAPTURE, RESTORED, model as frame_model
from vfs_iovec_model import PAGE, U64, rel

SUCCESS = b'HIA CPL3 OPEN READV WRITEV PREFIX SHARED OFD PASS'
ADMITTED = b'HIA GUEST OPEN FRAME ADMITTED'
REFUSED = b'HIA GUEST OPEN REFUSED UNCHANGED'
USER_FAIL = b'HIA GUEST OPEN USER MISMATCH'


def parse(raw):
    sizes = {'J': 24, 'B': 8992, 'V': 8992, 'Y': 4096, 'U': 4096,
             'C': 176, 'R': 160, 'H': 40}
    records = []
    at = 0
    while at < len(raw):
        assert at + 9 <= len(raw)
        kind = chr(raw[at])
        size = struct.unpack_from('<Q', raw, at + 1)[0]
        assert kind in sizes and size == sizes[kind] and at + 9 + size <= len(raw), (kind, size, at)
        records.append((kind, raw[at + 9:at + 9 + size]))
        at += 9 + size
    return records


def check_records(raw, table, case):
    records = parse(raw)
    expected = observations(case)
    assert len(records) == len(expected) * 8, (case, len(records), len(expected))
    returns = []
    first_canonical_difference = None
    for index, want in enumerate(expected):
        group = records[index * 8:index * 8 + 8]
        assert [kind for kind, _ in group] == ['J', 'B', 'V', 'Y', 'U', 'C', 'R', 'H']
        context, before, after, user_before, user_after, request, frame, supervisor = [data for _, data in group]
        nr, arg1, arg2, arg3 = want['abi']
        assert struct.unpack('<3Q', context) == (index, nr, want['result'] & U64)
        assert before == want['before'], (case, index, 'canonical-before')
        assert after == want['after'], (case, index, 'canonical-after')
        assert user_before == want['user_before'], (case, index, 'user-before')
        assert user_after == want['user_after'], (case, index, 'user-after')
        if want['result'] < 0 or nr in (19, 20) and want['result'] == 0:
            assert before == after and user_before == user_after
        status, receipt, expected_frame = frame_model(request, 16, b'?' * 160)
        assert status == 0 and receipt == struct.pack('<2Q', 0, 20) and frame == expected_frame
        target = 0x400000 + table[f'gopen_return_{index}'] - table['gopen_user_start']
        registers = dict(SEEDS, rax=nr, rdi=arg1, rsi=arg2, rdx=arg3,
                         r10=0x5051525354555657, rcx=target, r11=0x202)
        header = struct.unpack('<22Q', request)
        assert header[:7] == (1, want['result'] & U64, target, 0x43, 0x202, 0x602000, 0x3b)
        assert list(header[7:]) == [registers[name] & U64 for name in CAPTURE], (case, index, 'captured GPRs')
        phase, cs, ss, flags, rsp = struct.unpack('<5Q', supervisor)
        assert (phase, cs, ss, rsp) == (index + 1, 8, 0x10, table['stack_top'] - 16)
        assert not flags & 0x200
        if want['canonical_differs'] and first_canonical_difference is None:
            first_canonical_difference = index
        returns.append({'phase': index, 'syscall': nr, 'result': want['result'],
            'expected_result': want['expected'], 'frame_sha256': sha(frame),
            'capture_sha256': sha(request), 'canonical_before_sha256': sha(before),
            'canonical_after_sha256': sha(after), 'user_before_sha256': sha(user_before),
            'user_after_sha256': sha(user_after), 'user_rip': target,
            'user_rsp': 0x602000, 'supervisor_rsp': rsp})
    return expected, returns, first_canonical_difference


def check_fault(path, table, expected):
    events = [event for event in trace_events(path) if event['cpl'] == 3]
    assert len(events) == 1, events
    event = events[0]
    last = expected[-1]
    bad = last['observable_mismatch']
    label = 'gopen_user_bad' if bad else 'gopen_user_ok'
    rip = 0x400000 + table[label] - table['gopen_user_start']
    assert (event['vector'], event['error'], event['cs'], event['ss'], event['rip'], event['rsp']) == (
        6, 0, 0x43, 0x3b, rip, 0x602000), event
    nr, arg1, arg2, arg3 = last['abi']
    ret = 0x400000 + table[f'gopen_return_{last["index"]}'] - table['gopen_user_start']
    registers = dict(SEEDS, rax=last['result'] & U64, rdi=arg1 & U64,
        rsi=arg2 & U64, rdx=arg3 & U64, r10=0x5051525354555657,
        rcx=ret, r11=0x202, rsp=0x602000)
    if last['result'] == last['expected']:
        # The GPR witness passed. REPE CMPSB then compared the entire user page.
        correct = observations()[last['index']]['user_after']
        actual = last['user_after']
        consumed = next((i + 1 for i, pair in enumerate(zip(actual, correct))
                         if pair[0] != pair[1]), PAGE)
        registers.update(rax=0x735441434b475541, rdi=BASE + consumed,
            rsi=0x400000 + table[f'gopen_iov_after_{last["index"]}'] - table['gopen_user_start'] + consumed,
            rcx=PAGE - consumed)
    for name, value in registers.items():
        assert event['registers'][name] == value & U64, (name, event['registers'][name], value)
    return event


def linux_sequence():
    """Execute the interoperable prefix with real Linux FDs, aliasing and guards."""
    assert os.uname().machine == 'x86_64'
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    def raw(nr, *args):
        C.set_errno(0)
        result = libc.syscall(C.c_long(nr), *[C.c_ulong(value & U64) for value in args])
        return -C.get_errno() if result == -1 else result
    model = Model()
    descriptors = {}
    history = []
    old_cwd = Path.cwd()
    with tempfile.TemporaryDirectory(prefix='hia-iov-', dir='/dev/shm') as tmp:
        directory = Path(tmp)
        (directory / 'alpha').write_bytes(b'abcdef')
        (directory / 'beta').write_bytes(b'UVWXYZ')
        with mmap.mmap(-1, 3 * PAGE, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mapping:
            start = C.addressof(C.c_char.from_buffer(mapping))
            base = start + PAGE
            assert libc.mprotect(start, PAGE, 0) == 0
            assert libc.mprotect(start + 2 * PAGE, PAGE, 0) == 0
            os.chdir(directory)
            try:
                for index, original in enumerate(SCENARIO[:LINUX_PREFIX]):
                    row = deepcopy(original)
                    if row['kind'] == 'iov':
                        row['vectors'] = [(rel(PAGE) if address == 0x700000 else address, length)
                                          for address, length in row.get('vectors', ())]
                    page = before_page(row, base)
                    expected, expected_model, expected_page = advance(model, row, page, base)
                    nr, arg1, arg2, arg3 = abi(row, base)
                    C.memmove(base, page, PAGE)
                    if row['kind'] == 'open':
                        got = raw(nr, arg1, arg2, arg3, 0)
                        assert got >= 0
                        descriptors[expected] = got
                        result = expected
                    else:
                        logical = arg1 & 0xffffffff
                        actual_fd = descriptors.get(logical, -1)
                        if actual_fd >= 0:
                            actual_fd |= arg1 & 0xffffffff00000000
                        got = raw(nr, actual_fd, arg2, arg3)
                        if row['kind'] == 'dup' and got >= 0:
                            descriptors[expected] = got
                            result = expected
                        else:
                            result = got
                        if row['kind'] == 'close' and result == 0:
                            descriptors.pop(logical)
                    actual_page = C.string_at(base, PAGE)
                    assert result == expected and actual_page == expected_page, (
                        index, row['name'], result, expected)
                    for logical, (_, obj, clo) in enumerate(expected_model.fds):
                        if obj is None:
                            assert logical not in descriptors
                            continue
                        desc = expected_model.ofds[obj]
                        actual_fd = descriptors[logical]
                        assert raw(8, actual_fd, 0, 1) == desc[2], (index, logical, 'cursor')
                        assert raw(72, actual_fd, 1, 0) == int(clo)
                        assert raw(72, actual_fd, 3, 0) & 1027 == (desc[3] - 1) | desc[4]
                    files = {}
                    for name, inode in zip(('alpha', 'beta'), expected_model.inodes):
                        actual = (directory / name).read_bytes()
                        assert actual == bytes(inode[2][:inode[1]]), (index, name)
                        files[name] = sha(actual)
                    history.append({'phase': index, 'name': row['name'], 'syscall': nr,
                        'result': result, 'user_sha256': sha(actual_page), 'files': files,
                        'all_live_cursors_modes_and_cloexec_matched': True})
                    model = expected_model
            finally:
                for fd in descriptors.values():
                    os.close(fd)
                os.chdir(old_cwd)
                assert libc.mprotect(start, 3 * PAGE, mmap.PROT_READ | mmap.PROT_WRITE) == 0
    return {'status': 'PASS', 'kernel': ' '.join(os.uname()), 'file_type': 'tmpfs',
        'actual_prot_none_guard_pages': True, 'history': history,
        'matching_sequence_calls': len(history), 'guest_calls': len(SCENARIO),
        'bounded_capacity_suffix_excluded': list(range(LINUX_PREFIX, len(SCENARIO))),
        'pointer_translation': 'same relative captured page; unavailable 0x700000 maps to real PROT_NONE guard',
        'full_linux_acceptance': 'HOLD'}


def main(qemu, output):
    os.chdir(ROOT)
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=True)
    report_path = output / 'report.json'
    report = {'status': 'FAIL', 'full_linux_acceptance': 'HOLD', 'qemu_runs': []}
    def save():
        temporary = report_path.with_suffix('.tmp')
        temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
        temporary.replace(report_path)
    manifest_file = Path(f'build/{PREFIX}-build-report.json')
    manifest = json.loads(manifest_file.read_text())
    def sources():
        for filename, digest in manifest['inputs'].items():
            assert sha(Path(filename).read_bytes()) == digest, filename
        for case in manifest['cases'].values():
            for obj in case['objects'].values():
                for field, digest_field in (('object', 'object_sha256'), ('source', 'source_sha256')):
                    assert sha(Path(obj[field]).read_bytes()) == obj[digest_field], obj[field]
    sources()
    report['build_manifest_sha256'] = sha(manifest_file.read_bytes())
    report['inputs'] = manifest['inputs']
    save()
    report['linux_sequence'] = linux_sequence()
    save()
    for case in CASES:
        record = manifest['cases'][case]
        elf, image = Path(record['elf']), Path(record['image'])
        assert sha(elf.read_bytes()) == record['elf_sha256']
        assert sha(image.read_bytes()) == record['image_sha256']
        bound = verify_linked(elf, image, record['objects'])
        table = symbols(elf)
        assert bound['user_code_bytes'] < 0x200000
        for machine in ('pc', 'q35'):
            stem = output / f'{machine}-{case}'
            trace = stem.with_suffix('.trace')
            frames = stem.with_suffix('.frames')
            log = stem.with_suffix('.log')
            command = [str(qemu), '-accel', 'tcg', '-machine', machine, '-cpu', 'max', '-m', '128M',
                '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-no-reboot',
                '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', str(image),
                '-debugcon', 'file:' + str(frames), '-d', 'int', '-D', str(trace)]
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    timeout=45, check=False)
            log.write_bytes(result.stdout)
            wanted_exit = 45 if case == 'ok' else 35
            expected, returns, first_difference = check_records(frames.read_bytes(), table, case)
            lines = result.stdout.splitlines()
            marker = SUCCESS if case == 'ok' else USER_FAIL
            assert result.returncode == wanted_exit, (machine, case, result.returncode, result.stdout)
            assert lines.count(marker) == 1 and (case == 'ok' or SUCCESS not in lines)
            assert lines.count(ADMITTED) == len(expected)
            assert lines.count(REFUSED) == sum(row['result'] < 0 for row in expected)
            fault = check_fault(trace, table, expected)
            report['qemu_runs'].append({'machine': machine, 'case': case, 'command': command,
                'exit_code': result.returncode, 'full_return_frames': len(returns),
                'full_canonical_before_after_and_user_pages': len(returns),
                'first_deliberate_canonical_difference': first_difference,
                'exact_cpl3_fault': fault, 'returns': returns,
                'retained': {str(path): sha(path.read_bytes()) for path in (trace, frames, log)},
                'image_sha256': record['image_sha256'], 'native_objects_bound': bound['native_objects_bound']})
            save()
            print(f'{machine}/{case}: {len(returns)} full frames/state pairs, exact CPL3 UD2, exit {wanted_exit}')
    sources()
    assert sha(manifest_file.read_bytes()) == report['build_manifest_sha256']
    report['status'] = 'PASS'
    report['total_full_return_frames'] = sum(row['full_return_frames'] for row in report['qemu_runs'])
    report['all_target_code_hia'] = False
    report['scope'] = 'single captured user page, 1024 import count limit, finite 4096-byte RAM backing, native full GPR return'
    save()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('qemu')
    parser.add_argument('output')
    args = parser.parse_args()
    main(args.qemu, args.output)
