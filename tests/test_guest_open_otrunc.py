#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Raw Linux FD-window oracle and real CPL3 O_TRUNC canonical publication."""
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import subprocess
import resource
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_guest_open_otrunc import CASES, PREFIX, verify_linked
from guest_open_otrunc_scenario import SCENARIO, abi, advance, Model
from test_guest_fcntl import verify_trace

MASK = (1 << 64) - 1
FRAMES = {'ok': 89, 'omit-inode-publication': 10, 'omit-fd-publication': 9,
          'omit-zero-publication': 89, 'omit-open-identity': 10, 'omit-native-zero': 8,
          'old-size': 8, 'descriptor-stage': 8, 'ram-stage-tail': 8,
          'lookup-before-capacity': 32, 'name-error-before-capacity': 33}
LATE_REFUSALS = {'omit-fd-publication', 'omit-open-identity', 'omit-native-zero',
                 'old-size', 'descriptor-stage', 'ram-stage-tail',
                 'lookup-before-capacity', 'name-error-before-capacity'}
KERNEL_REFUSALS = {'omit-zero-publication'}


def linux_child():
    assert sys.platform == 'linux' and os.uname().machine == 'x86_64'
    syscall = C.CDLL(None, use_errno=True).syscall; syscall.restype = C.c_long
    def raw(nr, *args):
        C.set_errno(0)
        result = syscall(C.c_long(nr), *(C.c_ulonglong(x & MASK) for x in args))
        return -C.get_errno() if result == -1 else result
    base = 64; limit = base + 8; original = resource.getrlimit(resource.RLIMIT_NOFILE)
    assert original[0] >= limit and all(raw(72,base+i,1,0) == -9 for i in range(8))
    masters = {name: os.memfd_create('heptakernel-otrunc-' + name, os.MFD_CLOEXEC) for name in ('alpha', 'beta')}
    os.write(masters['alpha'], b'abcdef'); os.write(masters['beta'], b'UVWXYZ')
    holders = []
    for fd in range(3,base):
        if raw(72,fd,1,0) == -9:
            assert raw(292,masters['alpha'],fd,524288) == fd; holders.append(fd)
    resource.setrlimit(resource.RLIMIT_NOFILE,(limit,original[1]))
    buffer = C.create_string_buffer(b'Z' * 4096,4096); address = C.addressof(buffer)
    model = Model(); history = []; name_order = []
    def mapped(fd):
        low = fd & 0xffffffff
        translated = base + low if low < 0x80000000 - base else low
        return (fd & ~0xffffffff) | translated
    try:
        for phase, case in enumerate(SCENARIO):
            nr, fd, arg, count, offset, expected = abi(case); kind = case[0]
            if nr in (0,1,17,18): C.memset(address,0x5a,4096)
            if kind in ('write','pwrite'): C.memmove(address,case[2],len(case[2]))
            before = buffer.raw
            if nr == 257:
                if kind=='badpath':
                    pathname=C.create_string_buffer(b'')
                    pointer=C.addressof(pathname) if arg==0x600005 else arg
                else:
                    pathname=C.create_string_buffer(os.fsencode('/proc/self/fd/' + str(masters[case[2]]))
                        if case[2] in masters else b'/proc/self/fd/2147483647')
                    pointer=C.addressof(pathname)
                result = raw(257,fd,pointer,count,offset)
                if result >= 0: result -= base
            elif nr == 32:
                result = raw(32,mapped(fd))
                if result >= 0: result -= base
            elif nr in (33,292):
                result = raw(nr,mapped(fd),mapped(arg),count)
                if result >= 0: result -= base
            elif nr == 3: result = raw(3,mapped(fd))
            elif nr == 72: result = raw(72,mapped(fd),1,0)
            elif nr == 8: result = raw(8,mapped(fd),arg,count)
            elif nr == 77: result = raw(77,mapped(fd),arg)
            else: result = raw(nr,mapped(fd),address,count,offset)
            wanted = bytearray(before)
            if kind in ('read','pread'):
                payload = case[3] if kind == 'read' else case[4]; wanted[:len(payload)] = payload
            if kind == 'badpath' and all(row[1] is not None for row in model.fds):
                # Older hosts consume getname errors before FD allocation.
                # The kernel candidate always follows the pinned 7.3.4 source;
                # retain the exact host difference instead of calling it a match.
                assert expected == -24
                legacy = -2 if arg == 0x600005 else -14
                assert result in (expected, legacy),(phase,kind,result,expected)
                name_order.append({'phase':phase,'host_result':result,
                                   'pinned_result':expected,'legacy_result':legacy})
            else:
                assert result == expected,(phase,kind,result,expected)
            assert buffer.raw == bytes(wanted),(phase,kind,'buffer changed')
            advance(model,phase,case); cursors = {}
            for i, (_,obj,clo) in enumerate(model.fds):
                flags = raw(72,base+i,1,0)
                if obj is None:
                    assert flags == -9; continue
                desc = model.ofds[obj]; cursor = raw(8,base+i,0,1); status = raw(72,base+i,3,0)
                assert cursor == desc[2] and flags == int(clo),(phase,i,cursor,desc[2],flags,clo)
                assert status & 1539 == desc[4] | (desc[3] - 1)
                cursors[str(i)] = {'cursor':cursor,'cloexec':flags}
            for name,inode in zip(('alpha','beta'),model.inodes):
                assert os.pread(masters[name],4097,0) == bytes(inode[2][:inode[1]])
            history.append({'phase':phase,'syscall':nr,'result':result,'pinned_result':expected,
                            'matches_pinned_result':result==expected,'live_slots':cursors,
                            'user_buffer_sha256':hashlib.sha256(buffer.raw).hexdigest()})
    finally:
        for fd in range(base,limit): raw(3,fd)
        for fd in holders: os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE,original)
        for fd in masters.values(): os.close(fd)
    assert [r['host_result'] for r in name_order] in (
        [r['pinned_result'] for r in name_order], [r['legacy_result'] for r in name_order])
    matched = sum(row['matches_pinned_result'] for row in history)
    print(json.dumps({'status':'PASS','raw_syscall_calls':len(history),
        'matching_raw_syscall_calls':matched,'history':history,
        'host_name_error_order':'fd-first' if matched==len(history) else 'legacy-name-first',
        'pinned_name_error_order':'fd-first','host_order_differences':[
            row for row in name_order if row['host_result']!=row['pinned_result']],
        'truncating_open_calls':sum(abi(case)[0]==257 and bool(abi(case)[3]&512) for case in SCENARIO),
        'all_cursors_cloexec_and_canonical_bytes_checked_after_every_call':True,
        'private_fd_window':[base,limit-1],'rlimit_nofile_soft':limit,'lower_unused_descriptors_held':len(holders),
        'backing':'two Linux memfd files; independent open descriptions use /proc/self/fd; actual Linux FD limit matches eight admitted slots',
        'linux_release':os.uname().release,'full_linux_acceptance':'HOLD'},sort_keys=True))


def linux_reference(path):
    result = subprocess.run([sys.executable, '-I', '-S', '-B', __file__, '--linux-child'],
                            capture_output=True, text=True, timeout=20)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report['raw_syscall_calls'] == len(SCENARIO)
    assert report['matching_raw_syscall_calls'] + len(report['host_order_differences']) == len(SCENARIO)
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
            marker = (b'HIA CPL3 OPEN O_TRUNC INODE ALLOCATION ORDER PASS' if case == 'ok' else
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
                events = verify_trace(trace, record['user_ok_rip']); observation = 'terminal CPL3 UD2 reached; supervisor final canonical-state observer rejected omitted canonical inode zeroing'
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
    report = {'status': 'PASS', 'scope': 'native O_TRUNC shared inode, new OFD, preserved old cursors and allocation ordering through actual CPL3',
        'linux_matching_raw_syscall_calls': linux['matching_raw_syscall_calls'], 'guest_syscall_sites': len(SCENARIO),
        'native_initial_entry': manifest.get('native_entry'),
        'native_objects_bound_per_image': len(manifest['cases']['ok']['objects']), 'qemu_runs': observations,
        'all_target_code_hia': False, 'full_linux_acceptance': 'HOLD'}
    (build / f'{PREFIX}-report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    if sys.argv[1] == '--linux-child': linux_child()
    else: main(sys.argv[1])
