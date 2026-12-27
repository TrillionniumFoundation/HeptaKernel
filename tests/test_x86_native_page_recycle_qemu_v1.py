#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and boot bounded, generation-safe native HIA physical page recycling.

The assembly is an independent observer. It supplies a quiescent one-BSP
caller with exclusive page access; these are explicit harness premises.
This does not reclaim v5 task stacks or establish a general SMP grace period.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import bootstrap_hia_kernel as bootstrap
import normalize_x86_owner_current_frame_v1 as alpha
import archive_qualified_qemu as capsule

SOURCE = ROOT / 'src/x86_native_page_recycle_v1.hepta'
PARENT = ROOT / 'src/x86_native_page_owner.hepta'
BOOT = ROOT / 'tests/fixtures/x86_native_page_recycle_v1.S'
LINKER = ROOT / 'tests/fixtures/x86_native_page_recycle_v1.ld'
SCHEMA = 'heptakernel.native-page-recycle-qemu.v1'
ACTIVE_TOOLS = {}
PARENT_SHA256 = '55387ebc65a2687828f785b41ee2f56948aa8cdcfa99ee0f68c1df1f3f0236e3'
MUTATIONS = {
    'scrub-noop': ('observed:u64 = x86.atomic.cmpxchg64(address,previous,zero)',
                   'observed:u64 = x86.atomic.cmpxchg64(address,previous,previous)'),
    'reuse-old-generation': ('nextgen:u64 = int.add.wrap(pgen,one)',
                            'nextgen:u64 = bit.or(pgen,pgen)'),
    'live-owned-reclaim': ('old:u64 = x86.atomic.cmpxchg64(lp,retired,busy)',
                          'old:u64 = x86.atomic.cmpxchg64(lp,lo,busy)'),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return {'path': str(path), 'bytes': len(raw), 'sha256': digest(raw)}


def read(row):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}, 'Invalid artifact identity')
    require(identity(row['path']) == row, 'Artifact changed: ' + row['path'])
    return Path(row['path']).read_bytes()


def write(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n')


def run(argv, **kwargs):
    argv = [str(x) for x in argv]
    require(argv[0] in ACTIVE_TOOLS, 'Unbound verification tool: ' + argv[0])
    argv[0] = ACTIVE_TOOLS[argv[0]]
    return subprocess.run(argv, check=True, capture_output=True, timeout=60, **kwargs).stdout


def text(path):
    return run(['objcopy', '-O', 'binary', '-j', '.text', path, '/dev/stdout'])


def symbol(path, name):
    rows = [line.split() for line in run(['nm', '-n', path]).decode().splitlines()
            if line.split()[-1:] == [name]]
    require(len(rows) == 1, 'Missing or repeated ELF symbol: ' + name)
    return int(rows[0][0], 16)


def qemu_runtime(directory):
    root = Path(directory).resolve()
    manifest = json.loads((root / 'manifest.json').read_bytes())
    require(manifest['schema'] == 'heptakernel.qualified-qemu-runtime.v1' and
            manifest['status'] == 'CAPTURED' and manifest['qemu_sha256'] == capsule.QEMU_SHA256,
            'Expected the pinned captured QEMU runtime')
    require(manifest['builder_sha256'] == digest(Path(capsule.__file__).read_bytes()) and
            (root / 'run-qemu').read_text() == capsule.WRAPPER and
            digest((root / 'run-qemu').read_bytes()) == manifest['wrapper_sha256'],
            'Captured runtime builder or wrapper changed')
    seen = set()
    for row in manifest['files']:
        relative = Path(row['path'])
        require(not relative.is_absolute() and '..' not in relative.parts and str(relative) not in seen,
                'Runtime manifest contains an unsafe or repeated path')
        seen.add(str(relative))
        path = root / relative
        require(path.resolve().is_relative_to(root) and not path.is_symlink(), 'Runtime path escapes capsule')
        raw = path.read_bytes()
        require((len(raw), digest(raw)) == (row['bytes'], row['sha256']), 'Runtime member changed')
    require(manifest['binary'] == 'usr/bin/qemu-system-x86_64' and manifest['binary'] in seen and
            manifest['loader'] in seen, 'Unbound QEMU executable or loader')
    binary = identity(root / manifest['binary'])
    require(binary['sha256'] == capsule.QEMU_SHA256, 'Unexpected QEMU machine-code identity')
    return {'directory': str(root), 'manifest': identity(root / 'manifest.json'),
            'wrapper': identity(root / 'run-qemu'), 'binary': binary, 'files': len(seen),
            'qualification': 'captured package-owned runtime; exact member and pinned executable verification'}


def inputs():
    paths = [Path(__file__), SOURCE, PARENT, BOOT, LINKER, bootstrap.LOCK,
             Path(bootstrap.__file__), Path(alpha.__file__), Path(capsule.__file__)]
    return {str(p.resolve()): identity(p) for p in paths}


def command(machine, qemu, image):
    return [qemu, '-machine', machine, '-cpu', 'qemu64', '-smp', '1', '-m', '64M',
            '-accel', 'tcg', '-icount', 'shift=3,align=off,sleep=off', '-display', 'none',
            '-serial', 'none', '-monitor', 'none', '-no-reboot', '-nodefaults', '-no-user-config',
            '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-debugcon', 'stdio',
            '-global', 'isa-debugcon.iobase=0xe9', '-kernel', image]


def candidate_source(name):
    raw = SOURCE.read_text()
    if name != 'native':
        before, after = MUTATIONS[name]
        require(raw.count(before) == 1, 'Negative source control is ambiguous')
        raw = raw.replace(before, after)
    return raw


def build_case(name, compiler, output, report):
    output.mkdir()
    subject = candidate_source(name)
    admitted, normalization = alpha.normalize(subject)
    (output / 'subject.hepta').write_text(subject)
    (output / 'compiler.hepta').write_text(admitted)
    write(output / 'normalization.json', normalization)
    records = []
    case = {'name': name, 'compilations': records, 'subject': identity(output / 'subject.hepta'),
            'compiler_input': identity(output / 'compiler.hepta'),
            'normalization': identity(output / 'normalization.json')}
    report['cases'].append(case)
    for ordinal in (1, 2):
        process = subprocess.Popen([str(compiler)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env={'PATH': ''}, cwd=output)
        report['actual_compiler_executions'] += 1
        timed_out = False
        try:
            stdout, stderr = process.communicate(admitted.encode(), timeout=60)
        except subprocess.TimeoutExpired:
            timed_out = True
            process.kill()
            stdout, stderr = process.communicate(timeout=5)
        obj, err = output / f'raw-{ordinal}.o', output / f'compiler-{ordinal}.stderr'
        obj.write_bytes(stdout)
        err.write_bytes(stderr)
        records.append({'command': [str(compiler)], 'environment': {'PATH': ''}, 'timeout': timed_out,
                        'returncode': process.returncode, 'object': identity(obj), 'stderr': identity(err)})
        require(not timed_out and process.returncode == 0 and not stderr and stdout.startswith(b'\x7fELF'),
                'Pinned native compiler refused ' + name)
    require(read(records[0]['object']) == read(records[1]['object']), 'Native compiler is not reproducible')
    raw_obj, native_obj = output / 'raw-1.o', output / 'page-recycle.o'
    require(not run(['nm', '-u', raw_obj]).strip(), 'Native imports are not allowed')
    require(b'There are no relocations' in run(['readelf', '-Wr', raw_obj]), 'Native relocation found')
    run(['objcopy', '--redefine-sym', 'f0=page_recycle', raw_obj, native_obj])
    require(text(raw_obj) == text(native_obj), 'Symbol alias changed native text')
    observer, guest, image = output / 'observer.o', output / 'guest.elf', output / 'guest32.elf'
    run(['cc', '-m64', '-c', '-nostdlib', '-fno-pie', BOOT, '-o', observer])
    run(['ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
         '-T', LINKER, '-o', guest, observer, native_obj])
    run(['objcopy', '-O', 'elf32-i386', guest, image])
    sections = [line.split() for line in run(['objdump', '-h', guest]).decode().splitlines()
                if len(line.split()) >= 6 and line.split()[1] == '.text']
    require(len(sections) == 1, 'Linked text section is ambiguous')
    base = int(sections[0][3], 16)
    offset = symbol(guest, 'page_recycle') - base - symbol(native_obj, 'page_recycle')
    native, linked = text(native_obj), text(guest)
    require(offset >= 0 and linked[offset:offset+len(native)] == native == text(raw_obj),
            'Whole linked native body differs from the compiled HIA')
    require(text(image) == linked, 'ELF32 conversion changed text')
    slab, pool, end = (symbol(guest, n) for n in ('slab', 'pool', 'pool_end'))
    require(slab % 4096 == 0 and pool == slab + 45056 and end == pool + 262144 and end <= 2097152,
            'Physical pool geometry differs from the existing page-owner contract')
    require(symbol(guest, 'stack') >= end and symbol(guest, 'pml4') < slab,
            'Caller stack or page tables overlap reclaimable storage')
    case.update({'name': name, 'subject': identity(output / 'subject.hepta'),
            'compiler_input': identity(output / 'compiler.hepta'),
            'normalization': identity(output / 'normalization.json'), 'compilations': records,
            'native_object': identity(native_obj), 'observer': identity(observer),
            'guest': identity(guest), 'image': identity(image),
            'native_text_sha256': digest(native), 'native_text_bytes': len(native),
            'native_linked_offset': offset,
            'geometry': {'slab': slab, 'pool': pool, 'end': end, 'ledger': slab + 3584}})
    return case


def verify(path):
    report = json.loads(Path(path).read_bytes()) if isinstance(path, (str, Path)) else path
    require(report['schema'] == SCHEMA and report['status'] == 'PASS', 'Expected completed native campaign')
    require(report['source_inputs'] == inputs(), 'Campaign source closure changed')
    require(report['compiler_qualification'] == bootstrap.validate_compiler(Path(report['compiler_directory'])),
            'Pinned compiler artifacts changed')
    read(report['compiler'])
    require(set(report['tools']) == {'cc', 'ld', 'objcopy', 'nm', 'readelf', 'objdump'}, 'Tool inventory changed')
    for row in report['tools'].values():
        read(row)
    ACTIVE_TOOLS.clear()
    ACTIVE_TOOLS.update({name: row['path'] for name, row in report['tools'].items()})
    require(report['qemu'] == qemu_runtime(report['qemu']['directory']), 'QEMU qualification changed')
    require([c['name'] for c in report['cases']] == ['native', *MUTATIONS], 'Case inventory differs')
    boots = 0
    for case in report['cases']:
        name = case['name']
        raw = candidate_source(name)
        admitted, proof = alpha.normalize(raw)
        require(read(case['subject']) == raw.encode() and read(case['compiler_input']) == admitted.encode()
                and json.loads(read(case['normalization'])) == proof, 'Compiler source binding changed')
        require(len(case['compilations']) == 2, 'Two real compiler executions are required')
        for row in case['compilations']:
            require(row['command'] == [report['compiler']['path']] and row['environment'] == {'PATH': ''}
                    and row['returncode'] == 0 and row['timeout'] is False and not read(row['stderr']), 'Compilation observation differs')
        require(read(case['compilations'][0]['object']) == read(case['compilations'][1]['object']),
                'Repeated native objects differ')
        for key in ('native_object', 'observer', 'guest', 'image'):
            read(case[key])
        raw_native = text(case['compilations'][0]['object']['path'])
        native = text(case['native_object']['path'])
        linked = text(case['guest']['path'])
        at = case['native_linked_offset']
        require(raw_native == native == linked[at:at+len(native)] and
                text(case['image']['path']) == linked and digest(native) == case['native_text_sha256']
                and len(native) == case['native_text_bytes'], 'Native-to-image text binding changed')
        require([m['machine'] for m in case['machines']] == ['pc', 'q35'], 'Machine inventory differs')
        expected = (33, b'P') if name == 'native' else (35, b'F')
        for machine in case['machines']:
            require(machine['command'] == command(machine['machine'], report['qemu']['wrapper']['path'],
                                                  case['image']['path']), 'QEMU command changed')
            require(machine['returncode'] == expected[0] and read(machine['stdout']) == expected[1]
                    and not read(machine['stderr']) and machine['finished_ns'] > machine['started_ns'],
                    'Guest observation differs')
            boots += 1
    require(report['actual_guest_boots'] == boots == 8 and report['positive_guest_boots'] == 2
            and report['negative_control_boots'] == 6 and report['actual_compiler_executions'] == 8,
            'Native execution inventory differs')
    require(report['v5_task_stack_reclamation'] is False and report['smp_grace_period'] is False
            and report['production_adoption'] is False and report['full_linux_acceptance'] == 'HOLD',
            'Unsupported acceptance claim')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir', type=Path)
    parser.add_argument('--qemu-runtime', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-report', type=Path)
    args = parser.parse_args()
    if args.verify_report:
        require(not any((args.compiler_dir, args.qemu_runtime, args.output)), 'Replay must not launch a build')
        report = verify(args.verify_report)
        print(json.dumps({'status': 'PASS', 'saved_guest_boots': report['actual_guest_boots'], 'new_guest_boots': 0}))
        return
    require(all((args.compiler_dir, args.qemu_runtime, args.output)), 'All build arguments are required')
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = {'schema': SCHEMA, 'status': 'FAIL', 'cases': [], 'actual_guest_boots': 0,
              'actual_compiler_executions': 0, 'positive_guest_boots': 0, 'negative_control_boots': 0,
              'v5_task_stack_reclamation': False, 'smp_grace_period': False,
              'production_adoption': False, 'full_linux_acceptance': 'HOLD',
              'caller_premises': ['one BSP with IF=0', 'exclusive old-page reachability abandoned',
                                  'no DMA/NMI access to the private arena', 'permanent disjoint control stack']}
    try:
        report.update(source_inputs=inputs(), compiler_directory=str(args.compiler_dir.resolve()),
                      compiler_qualification=bootstrap.validate_compiler(args.compiler_dir.resolve()),
                      compiler=identity(args.compiler_dir.resolve() / 'compiler-rebuilt-2'),
                      qemu=qemu_runtime(args.qemu_runtime))
        require(digest(PARENT.read_bytes()) == PARENT_SHA256, 'Original page-owner contract changed')
        report['tools'] = {name: identity(shutil.which(name)) for name in ('cc', 'ld', 'objcopy', 'nm', 'readelf', 'objdump')}
        ACTIVE_TOOLS.clear()
        ACTIVE_TOOLS.update({name: row['path'] for name, row in report['tools'].items()})
        for name in ['native', *MUTATIONS]:
            case = build_case(name, Path(report['compiler']['path']), output / name, report)
            case['machines'] = []
            for machine in ('pc', 'q35'):
                folder = output / name / machine
                folder.mkdir()
                argv = command(machine, report['qemu']['wrapper']['path'], case['image']['path'])
                observation = {'machine': machine, 'command': argv, 'started_ns': time.monotonic_ns()}
                case['machines'].append(observation)
                process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                report['actual_guest_boots'] += 1
                try:
                    stdout, stderr = process.communicate(timeout=30)
                except subprocess.TimeoutExpired:
                    process.kill()
                    stdout, stderr = process.communicate(timeout=5)
                    observation['timeout'] = True
                (folder / 'stdout').write_bytes(stdout)
                (folder / 'stderr').write_bytes(stderr)
                observation.update(returncode=process.returncode, finished_ns=time.monotonic_ns(),
                                   stdout=identity(folder / 'stdout'), stderr=identity(folder / 'stderr'))
                expected = (33, b'P') if name == 'native' else (35, b'F')
                require((process.returncode, stdout) == expected and not stderr,
                        'Native physical observer failed: ' + name + '/' + machine)
                report['positive_guest_boots' if name == 'native' else 'negative_control_boots'] += 1
                print(json.dumps({'case': name, 'machine': machine, 'returncode': process.returncode,
                                  'serial': stdout.decode(), 'status': 'PASS'}), flush=True)
        report['status'] = 'PASS'
        verify(report)
    except BaseException as error:
        report['status'] = 'FAIL'
        report['error'] = repr(error)
        raise
    finally:
        write(output / 'report.json', report)


if __name__ == '__main__':
    main()
