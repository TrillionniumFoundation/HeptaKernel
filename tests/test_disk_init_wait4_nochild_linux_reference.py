#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Record raw wait4 returns in a fresh Linux process with no child processes.

This executes the running host kernel. The separately retained Linux 7.3.4
source fixes the reviewed semantics; this command does not execute that
pinned kernel or HIA. Each request and result is retained in readable JSONL.
The worker never forks and checks for ECHILD with non-reaping waitid probes
before and after the campaign. Both output pointers are deliberately invalid: negative wait4
returns must precede status and rusage copying.

An x32-marked number is a separate Linux ABI. Its availability depends on the
host configuration, so the reference records either ENOSYS or the empty-child
ECHILD result. The HIA routing tests separately require that number to be
delegated, without treating it as native x86-64 wait4.
"""
from __future__ import annotations

import argparse
import collections
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / 'tests/linux_reference/wait4_nochild_locked'
PINNED_SOURCE = REFERENCE / 'kernel/exit.c'
PROVENANCE = REFERENCE / 'provenance.json'
LINUX_LOCK = ROOT / 'compatibility/linux-source-lock.json'
COMMIT = '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
BLOB = '25a68e1a960529dbeb2dd3f966d81a21f8fe1399'
DIGEST = 'f544201997253c81d5446dec93eba74aa588efacacb05d3415ddf736d2642a68'
SCHEMA = 'heptakernel.wait4-nochild-host-linux-reference.v1'
MASK = (1 << 64) - 1
HIGHS = (0, 1 << 32, 1 << 63, 0xffffffff00000000)
ROUTING_HIGHS = HIGHS + (0x13579bdf00000000,)
ROUTING_ALIASES = (0x4000003d, 0x8000003d, 0xffffff3d, 0xffffffff)


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def source_binding():
    raw = PINNED_SOURCE.read_bytes()
    reference = json.loads(PROVENANCE.read_bytes())
    require(reference['schema'] == 'heptakernel.wait4-nochild-linux-source.v1', 'Reference schema differs')
    require(reference['repository'] == 'gregkh/linux' and reference['commit'] == COMMIT,
            'Pinned repository or commit differs')
    require(reference['upstream_path'] == 'kernel/exit.c' and
            reference['local_path'] == PINNED_SOURCE.relative_to(ROOT).as_posix(), 'Reference path differs')
    require(type(reference['bytes']) is int and reference['bytes'] == len(raw) == 51385,
            'Complete Linux source length differs')
    require(reference['sha256'] == hashlib.sha256(raw).hexdigest() == DIGEST, 'Linux source bytes differ')
    blob = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
    require(reference['git_blob_sha'] == blob == BLOB, 'Linux Git blob differs')
    require(json.loads(LINUX_LOCK.read_bytes())['linux']['commit'] == COMMIT, 'Repository Linux lock differs')
    paths = (Path(__file__).resolve(), PINNED_SOURCE, PROVENANCE, LINUX_LOCK)
    return {p.relative_to(ROOT).as_posix(): identity(p) for p in paths}


def linux_nochild_result(pid_register, options_register):
    # Independent pid_t/int interpretation, matching the reviewed kernel_wait4 order.
    allowed = sum(1 << bit for bit in (0, 1, 3, 29, 30, 31))
    options = options_register % (1 << 32)
    if options & (0xffffffff ^ allowed):
        return -22
    pid = pid_register % (1 << 32)
    if pid >= 1 << 31:
        pid -= 1 << 32
    return -3 if pid == -(1 << 31) else -10


def cases():
    rows = []
    def add(label, category, number, pid, options, expected):
        rows.append(dict(label=label, category=category,
                         registers=dict(rax=number, rdi=pid, rsi=MASK, rdx=options,
                                        r10=MASK, r8=0, r9=0), expected_results=expected))
    pids = (0, 1, 2, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe, 0xffffffff)
    bits = (0, 1, 3, 29, 30, 31)
    for choice in range(64):
        option = sum(1 << bit for i, bit in enumerate(bits) if choice >> i & 1)
        for pid in pids:
            for index, high in enumerate(HIGHS):
                add(f'legal/{choice:02d}/{pid:08x}/{index}', 'native-wait4', high | 61,
                    high | pid, high | option, [linux_nochild_result(high | pid, high | option)])
    for bit in sorted(set(range(32)) - set(bits)):
        for pid in (0x80000000, 0xffffffff):
            for index, high in enumerate(HIGHS):
                add(f'illegal/{bit}/{pid:08x}/{index}', 'native-wait4', high | 61,
                    high | pid, high | (1 << bit) | 0xe000000b, [-22])
    for low in ROUTING_ALIASES:
        category = 'x32-wait4-feature' if low == 0x4000003d else 'negative-syscall-number'
        expected = [-38, -10] if category == 'x32-wait4-feature' else [-38]
        for index, high in enumerate(ROUTING_HIGHS):
            add(f'routing/{low:08x}/{index}', category, high | low, MASK, 1, expected)
    require(len(rows) == len({r['label'] for r in rows}) == 2276, 'Campaign inventory differs')
    return rows


def encoded_registers(row):
    return {name: f'0x{value:016x}' for name, value in row['registers'].items()}


def child_state():
    pid = os.getpid()
    threads = sorted(int(p.name) for p in Path('/proc/self/task').iterdir())
    require(threads == [pid], 'Reference worker is not a single task')
    children_path = Path('/proc/self/task') / str(pid) / 'children'
    children = children_path.read_text().split() if children_path.is_file() else None
    require(children in (None, []), 'Reference worker has children')
    # /proc/.../children is optional on Linux. A non-reaping waitid probe
    # establishes the same premise without depending on that kernel option.
    library = ctypes.CDLL(None, use_errno=True)
    syscall = library.syscall
    syscall.restype = ctypes.c_long
    info = ctypes.create_string_buffer(128)
    address = ctypes.addressof(info)
    options = 0x01000005  # WNOWAIT | WEXITED | WNOHANG; P_ALL == 0.
    ctypes.set_errno(0)
    result = int(syscall(ctypes.c_long(247), ctypes.c_long(0), ctypes.c_long(0),
                         ctypes.c_void_p(address), ctypes.c_long(options), ctypes.c_void_p(0)))
    error = ctypes.get_errno()
    require(result == -1 and error == 10 and info.raw == bytes(128),
            'Non-reaping waitid did not confirm ECHILD')
    registers = dict(rax=247, rdi=0, rsi=0, rdx=address, r10=options, r8=0, r9=0)
    return dict(pid=pid, proc_child_pids=children, thread_ids=threads,
                nochild_probe=dict(registers={k: f'0x{v:016x}' for k, v in registers.items()},
                    libc_return=result, errno=error, kernel_result=-error,
                    siginfo_bytes=128, siginfo_after_hex=info.raw.hex()))


def emit(row):
    print(json.dumps(row, sort_keys=True, separators=(',', ':'), allow_nan=False), flush=True)


def worker():
    require(sys.platform == 'linux' and platform.machine() == 'x86_64', 'Reference requires Linux x86-64')
    require(sys.byteorder == 'little' and ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_long) == 8,
            'Reference requires the native 64-bit Linux ABI')
    sources = source_binding()
    before = child_state()
    uname = os.uname()
    host = {name: getattr(uname, name) for name in ('sysname', 'release', 'version', 'machine')}
    host.update(python=sys.version, libc=list(platform.libc_ver()))
    emit(dict(event='start', host=host, process=before, source_inputs=sources))
    library = ctypes.CDLL(None, use_errno=True)
    syscall = library.syscall
    syscall.restype = ctypes.c_long
    count = 0
    for ordinal, row in enumerate(cases()):
        r = row['registers']
        ctypes.set_errno(0)
        returned = int(syscall(ctypes.c_ulonglong(r['rax']), ctypes.c_ulonglong(r['rdi']),
                               ctypes.c_void_p(r['rsi']), ctypes.c_ulonglong(r['rdx']),
                               ctypes.c_void_p(r['r10']), ctypes.c_ulonglong(r['r8']),
                               ctypes.c_ulonglong(r['r9'])))
        error = ctypes.get_errno()
        result = -error if returned == -1 else returned
        emit(dict(event='syscall', ordinal=ordinal, label=row['label'], category=row['category'],
                  registers=encoded_registers(row), libc_return=returned, errno=error,
                  kernel_result=result, expected_results=row['expected_results']))
        count += 1
        require(result in row['expected_results'], 'Linux return differs for ' + row['label'])
    after = child_state()
    require(all(after[k] == before[k] for k in ('pid', 'proc_child_pids', 'thread_ids')) and
            source_binding() == sources, 'Worker identity or source changed')
    emit(dict(event='complete', actual_linux_syscalls=count + 2, campaign_linux_syscalls=count,
              nochild_probe_syscalls=2, process=after,
              native_hia_calls=0, guest_boots=0, pinned_linux_kernel_executions=0))


def validate_stream(raw):
    events = [json.loads(line) for line in raw.decode().splitlines()]
    expected = cases()
    require(len(events) == len(expected) + 2, 'Incomplete Linux reference stream')
    first, last = events[0], events[-1]
    require(first['event'] == 'start' and last['event'] == 'complete', 'Worker event boundaries differ')
    require(first['source_inputs'] == source_binding(), 'Worker source binding differs')
    process = first['process']
    require(type(process['pid']) is int and process['pid'] > 0 and
            process['proc_child_pids'] in (None, []) and process['thread_ids'] == [process['pid']],
            'Worker no-child premise differs')
    require(all(last['process'][k] == process[k] for k in ('pid', 'proc_child_pids', 'thread_ids')) and
            type(last['actual_linux_syscalls']) is int and last['actual_linux_syscalls'] == 2278 and
            type(last['campaign_linux_syscalls']) is int and last['campaign_linux_syscalls'] == 2276 and
            type(last['nochild_probe_syscalls']) is int and last['nochild_probe_syscalls'] == 2,
            'Completed worker count or process differs')
    for state in (process, last['process']):
        probe = state['nochild_probe']
        require(type(probe['libc_return']) is int and probe['libc_return'] == -1 and
                type(probe['errno']) is int and probe['errno'] == 10 and
                type(probe['kernel_result']) is int and probe['kernel_result'] == -10 and
                type(probe['siginfo_bytes']) is int and probe['siginfo_bytes'] == 128 and
                probe['siginfo_after_hex'] == bytes(128).hex(), 'No-child waitid probe differs')
        registers = probe['registers']
        require(set(registers) == {'rax', 'rdi', 'rsi', 'rdx', 'r10', 'r8', 'r9'} and
                all(type(v) is str and len(v) == 18 and v.startswith('0x') for v in registers.values()),
                'No-child waitid registers differ')
        numbers = {name: int(value, 16) for name, value in registers.items()}
        require(0 < numbers['rdx'] < (1 << 64) and numbers ==
                dict(rax=247, rdi=0, rsi=0, rdx=numbers['rdx'], r10=0x01000005, r8=0, r9=0),
                'No-child waitid request was not non-reaping')
    for key in ('native_hia_calls', 'guest_boots', 'pinned_linux_kernel_executions'):
        require(type(last[key]) is int and last[key] == 0, 'Unsupported execution claim')
    require(first['host']['sysname'] == 'Linux' and first['host']['machine'] == 'x86_64', 'Host ABI differs')
    counts = collections.Counter()
    native = collections.Counter()
    x32 = set()
    for ordinal, (case, record) in enumerate(zip(expected, events[1:-1], strict=True)):
        require(record['event'] == 'syscall' and type(record['ordinal']) is int and
                record['ordinal'] == ordinal, 'Call order differs')
        for name in ('label', 'category', 'expected_results'):
            require(record[name] == case[name], 'Call identity differs: ' + name)
        require(record['registers'] == encoded_registers(case), 'Raw syscall registers differ')
        require(all(type(record[k]) is int for k in ('libc_return', 'errno', 'kernel_result')),
                'Return fields must be integers')
        require(record['libc_return'] == -1 and record['errno'] > 0 and
                record['kernel_result'] == -record['errno'] and
                record['kernel_result'] in case['expected_results'], 'Raw Linux result differs')
        counts[str(record['kernel_result'])] += 1
        if case['category'] == 'native-wait4':
            native[str(record['kernel_result'])] += 1
        if case['category'] == 'x32-wait4-feature':
            x32.add(record['kernel_result'])
    require(dict(native) == {'-10': 1792, '-3': 256, '-22': 208}, 'Native wait4 outcome counts differ')
    require(len(x32) == 1, 'x32 host availability changed across high32 aliases')
    return dict(host=first['host'], actual_linux_syscalls=len(expected) + 2, native_wait4_calls=2256,
                routing_calls=20, nochild_probe_syscalls=2, outcome_counts=dict(counts), native_wait4_outcomes=dict(native),
                x32_wait4_result=next(iter(x32)), worker_process=process)


def files(output):
    return {p.relative_to(output).as_posix(): identity(p) for p in sorted(output.rglob('*'))
            if p.is_file() and p.name != 'report.json'}


def verify_existing(output):
    output = Path(output).resolve()
    report = json.loads((output / 'report.json').read_bytes())
    require(report['schema'] == SCHEMA and report['status'] == 'PASS', 'Reference did not pass')
    require(report['source_inputs'] == source_binding(), 'Current reference sources differ')
    for name, row in report['source_inputs'].items():
        saved = (output / 'inputs' / name).read_bytes()
        require(len(saved) == row['bytes'] and hashlib.sha256(saved).hexdigest() == row['sha256'],
                'Saved source differs: ' + name)
    require(report['artifacts'] == files(output), 'Reference artifact bytes differ')
    observed = validate_stream((output / 'requests-results.jsonl').read_bytes())
    require(observed == report['observed'], 'Reference summary differs from complete raw stream')
    require(report['worker_exit_code'] == 0 and (output / 'worker.stderr').read_bytes() == b'',
            'Reference worker failed')
    require(report['scope'] == dict(host_linux_execution=True, pinned_source_review=True,
            pinned_linux_kernel_execution=False, hia_execution=False, guest_execution=False,
            default_runtime_qualification=False, children_created_by_worker=0), 'Reference scope differs')
    return dict(status='READBACK_PASS', observed_linux_syscalls=2278,
                new_linux_syscalls=0, native_hia_calls=0, guest_boots=0)


def run(output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    sources = source_binding()
    for name, row in sources.items():
        destination = output / 'inputs' / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(Path(row['path']).read_bytes())
    command = [sys.executable, '-I', '-S', '-B', str(Path(__file__).resolve()), '--worker']
    (output / 'command.json').write_text(json.dumps(dict(command=command, timeout_seconds=30,
        controller_starts_one_fresh_worker=True, worker_creates_no_children=True), indent=2) + '\n')
    report = dict(schema=SCHEMA, status='FAIL', source_inputs=sources,
                  scope=dict(host_linux_execution=True, pinned_source_review=True,
                  pinned_linux_kernel_execution=False, hia_execution=False, guest_execution=False,
                  default_runtime_qualification=False, children_created_by_worker=0))
    try:
        process = subprocess.run(command, capture_output=True, timeout=30, check=False)
        (output / 'requests-results.jsonl').write_bytes(process.stdout)
        (output / 'worker.stderr').write_bytes(process.stderr)
        report['worker_exit_code'] = process.returncode
        require(process.returncode == 0 and process.stderr == b'', 'Linux worker failed; raw streams retained')
        report['observed'] = validate_stream(process.stdout)
        require(source_binding() == sources, 'Reference inputs changed during execution')
        report.update(status='PASS', artifacts=files(output))
    except subprocess.TimeoutExpired as error:
        (output / 'requests-results.jsonl').write_bytes(error.stdout or b'')
        (output / 'worker.stderr').write_bytes(error.stderr or b'')
        report['error'] = 'worker timed out; partial streams retained'
        raise
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + '\n')
    verify_existing(output)
    return report


def main():
    require(not sys.flags.optimize and __debug__, 'Reference validation requires assertions enabled')
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    mode.add_argument('--output', type=Path)
    mode.add_argument('--verify-existing', type=Path)
    args = parser.parse_args()
    if args.worker:
        worker()
    elif args.verify_existing:
        print(json.dumps(verify_existing(args.verify_existing), sort_keys=True))
    else:
        result = run(args.output)
        print(json.dumps(dict(status=result['status'], **result['observed'],
                              native_hia_calls=0, guest_boots=0), sort_keys=True))


if __name__ == '__main__':
    main()
