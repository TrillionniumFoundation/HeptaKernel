#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind emulator and fixture tools; execute only versions and paused machines.

The unchanged guest consumer must accept the complete current-file bindings
before publication. This step credits no kernel compilation or guest code.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Tool qualification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
QEMU_SHA = 'd3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
WRAPPER_SHA = 'ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6'
E2FS_WRAPPER_SHA = '3bfc5268f0d19e553c9989b53122ac1f1a4295fe0c15ed8140d2e08aa213972b'
TOOLS = ('mke2fs', 'debugfs', 'e2fsck')
SCHEMA = 'heptakernel.ai395-matrix-runtime-tool-qualification.v1'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(path):
    path = Path(path).resolve(strict=True)
    require(path.is_file(), 'Expected regular file: ' + str(path))
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n')


def captured_path(root, name):
    require(isinstance(name, str) and bool(name), 'Empty captured path')
    relative = Path(name)
    require(not relative.is_absolute() and relative.as_posix() == name and
            all(part not in ('', '.', '..') for part in name.split('/')),
            'Noncanonical captured path: ' + name)
    root = root.resolve(strict=True)
    path = root / relative
    require(path.resolve(strict=True).is_relative_to(root), 'Captured path escaped root')
    for part in (path, *path.parents):
        if part == root:
            break
        require(not part.is_symlink(), 'Captured path uses a symlink: ' + str(part))
    require(path.is_file(), 'Captured file missing: ' + name)
    return path


def verify_payload(root, rows, expected_count):
    require(isinstance(rows, list) and len(rows) == expected_count, 'Captured file count differs')
    names = [row['path'] for row in rows]
    require(len(names) == len(set(names)), 'Duplicate captured file')
    bound = []
    for row in rows:
        path = captured_path(root, row['path']); current = identity(path)
        require(type(row['bytes']) is int and current['bytes'] == row['bytes'] and
                current['sha256'] == row['sha256'], 'Captured bytes changed: ' + row['path'])
        if 'mode' in row:
            require(type(row['mode']) is int and stat.S_IMODE(path.stat().st_mode) == row['mode'],
                    'Captured mode changed: ' + row['path'])
        bound.append(current)
    return bound


def clean_environment():
    environment = {key: value for key, value in os.environ.items() if not key.startswith('LD_')}
    environment.update(LC_ALL='C', MKE2FS_CONFIG='/dev/null')
    return environment


def command(output, journal, label, argv, *, stdin=None, timeout=30):
    require(re.fullmatch(r'[a-z0-9-]+', label) is not None, 'Invalid command label')
    require(not any(row['label'] == label for row in journal), 'Duplicate command label')
    argv = list(map(str, argv)); started = time.monotonic()
    try:
        result = subprocess.run(argv, input=stdin, capture_output=True, text=True,
                                env=clean_environment(), timeout=timeout)
        stdout, stderr, code, timed_out = result.stdout, result.stderr, result.returncode, False
    except subprocess.TimeoutExpired as error:
        def decode(value):
            return value.decode(errors='replace') if isinstance(value, bytes) else value or ''
        stdout, stderr, code, timed_out = decode(error.stdout), decode(error.stderr), None, True
    except OSError as error:
        stdout, stderr, code, timed_out = '', repr(error), None, False
    streams = {}
    for name, value in (('stdout', stdout), ('stderr', stderr)):
        path = output / (label + '.' + name); path.write_text(value); streams[name] = identity(path)
    row = dict(label=label, argv=argv, returncode=code, timed_out=timed_out,
               elapsed_seconds=time.monotonic() - started, timeout_seconds=timeout,
               stdin=stdin, locale='C', loader_environment_removed=True, **streams)
    journal.append(row); write_json(output / 'commands.json', journal)
    require(code == 0 and not timed_out, 'Tool command failed: ' + label)
    return stdout + stderr


def ldd_paths(output):
    """Account for every dependency row; missing or unknown lines fail."""
    paths = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        if re.fullmatch(r'linux-vdso\.so\.[0-9]+ \(0x[0-9a-f]+\)', line):
            continue
        matched = re.fullmatch(r'[^\s]+ => (/[^\s]+) \(0x[0-9a-f]+\)', line)
        if matched is None:
            matched = re.fullmatch(r'(/[^\s]+) \(0x[0-9a-f]+\)', line)
        require(matched is not None, 'Unrecognized or unresolved dependency: ' + line)
        paths.append(Path(matched.group(1)))
    require(paths, 'No dynamic dependencies were observed')
    return sorted(set(paths))


def qualify_system_e2fs(output, journal):
    ldd = shutil.which('ldd'); require(ldd is not None, 'ldd is missing')
    result, dependencies = {}, {}
    for name in TOOLS:
        selected = shutil.which(name)
        require(selected is not None, 'Filesystem fixture tool is missing: ' + name)
        path = Path(selected).resolve(strict=True)
        require(os.access(path, os.X_OK) and path.read_bytes().startswith(b'\x7fELF'),
                'System fixture tool is not an executable ELF: ' + name)
        tool = identity(path)
        version = command(output, journal, name + '-version', [path, '-V'])
        require(re.search(r'\b' + name + r'\s+\d+\.\d+', version) is not None,
                'Filesystem version output differs: ' + name)
        observed = command(output, journal, name + '-ldd', [ldd, path])
        rows = [identity(value) for value in ldd_paths(observed)]
        dependencies.update({row['path']: row for row in rows})
        result[name] = dict(tool=tool, version=version, dependencies=rows)
    return result, dict(sorted(dependencies.items())), dict(mode='system-elf', ldd=identity(ldd))


def qualify_portable_e2fs(root, output, journal):
    root = root.resolve(strict=True); manifest_path = root / 'manifest.json'
    manifest = json.loads(manifest_path.read_bytes())
    require(manifest['schema'] == 'heptakernel.portable-e2fsprogs.v1' and
            manifest['status'] == 'CAPTURED' and manifest['wrapper_sha256'] == E2FS_WRAPPER_SHA and
            set(manifest['tools']) == set(TOOLS), 'Portable filesystem manifest differs')
    bound = verify_payload(root, manifest['files'], 11)
    names = {row['path'] for row in manifest['files']}
    require(manifest['loader'] in names, 'Portable filesystem loader is not captured')
    captured_path(root, manifest['loader'])
    for name in manifest['library_directories']:
        relative = Path(name)
        require(not relative.is_absolute() and relative.as_posix() == name and
                all(part not in ('', '.', '..') for part in name.split('/')) and
                (root / relative).resolve(strict=True).is_relative_to(root),
                'Portable filesystem library path escaped')
    result = {}; dependencies = {row['path']: row for row in bound}
    dependencies[str(manifest_path)] = identity(manifest_path)
    for name in TOOLS:
        wrapper = captured_path(root, 'bin/' + name)
        require(identity(wrapper)['sha256'] == E2FS_WRAPPER_SHA and os.access(wrapper, os.X_OK),
                'Portable filesystem wrapper differs: ' + name)
        source = manifest['tools'][name]
        require(source['path'] in names and identity(captured_path(root, source['path']))['sha256'] == source['sha256'],
                'Portable filesystem executable is not captured: ' + name)
        version = command(output, journal, name + '-version', [wrapper, '-V'])
        require(version == source['version_stdout'] + source['version_stderr'],
                'Portable filesystem version differs: ' + name)
        result[name] = dict(tool=identity(wrapper), version=version, captured_binary=identity(root / source['path']))
    return result, dict(sorted(dependencies.items())), dict(mode='portable-captured-loader',
        manifest=identity(manifest_path), payload_files=bound, original_source_host_rechecked=False)


def qemu_receipt_binding(receipt, manifest, payload):
    if receipt.get('schema') == 'heptakernel.local-restored-tool-bundle.v1':
        require(receipt['status'] == 'PASS_PAYLOAD_AND_VERSION' and receipt['bundle'] == 'qemu' and
                receipt['original_manifest_unchanged'] is True and receipt['runtime_manifest'] == manifest and
                receipt['payload_files'] == payload and
                type(receipt['new_guest_executions']) is int and receipt['new_guest_executions'] == 0 and
                type(receipt['new_kernel_executions']) is int and receipt['new_kernel_executions'] == 0,
                'Restored QEMU receipt differs')
        require(identity(receipt['archive']['path']) == receipt['archive'], 'Restored QEMU archive changed')
        return 'restored-captured-runtime'
    require(receipt['status'] == 'PASS' and type(receipt['files']) is int and receipt['files'] == 169 and
            receipt['qemu_sha256'] == QEMU_SHA and type(receipt['guest_executions']) is int and
            receipt['guest_executions'] == 0 and receipt['manifest_sha256'] == manifest['sha256'],
            'QEMU capture receipt differs')
    return 'current-package-capture'


def qualify(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
                  producer=identity(__file__), kernel_compilations=0, native_subject_entries=0,
                  guest_executions=0, paused_machine_initializations=0,
                  default_runtime_integrated=False, full_linux_acceptance='HOLD')
    journal = []; pending = output / 'pending-report.json'
    try:
        root = args.qemu_runtime.resolve(strict=True)
        manifest_path = root / 'manifest.json'; manifest = json.loads(manifest_path.read_bytes())
        require(manifest['schema'] == 'heptakernel.qualified-qemu-runtime.v1' and
                manifest['qemu_sha256'] == QEMU_SHA and manifest['wrapper_sha256'] == WRAPPER_SHA,
                'QEMU manifest schema or pin differs')
        bound = verify_payload(root, manifest['files'], 169)
        wrapper = captured_path(root, 'run-qemu'); binary = captured_path(root, manifest['binary'])
        require(identity(wrapper)['sha256'] == WRAPPER_SHA and identity(binary)['sha256'] == QEMU_SHA,
                'Actual QEMU binary or wrapper differs')
        require(os.access(wrapper, os.X_OK) and os.access(binary, os.X_OK), 'QEMU is not executable')
        receipt = json.loads(args.qemu_receipt.read_bytes())
        receipt_mode = qemu_receipt_binding(receipt, identity(manifest_path), bound)
        version = command(output, journal, 'qemu-version', [wrapper, '--version'])
        require('QEMU emulator version 10.0.13' in version, 'Qualified QEMU version differs')
        for machine, nic in (('pc', 'e1000'), ('q35', 'e1000e')):
            command(output, journal, 'qemu-paused-' + machine,
                    [wrapper, '-machine', machine + ',accel=tcg', '-m', '64M',
                     '-display', 'none', '-serial', 'none', '-monitor', 'stdio', '-S',
                     '-nic', 'none', '-device', nic + ',romfile=efi-' + nic + '.rom'], stdin='quit\n')
            report['paused_machine_initializations'] += 1
        portable = getattr(args, 'portable_e2fs_runtime', None)
        e2fs, dependencies, provenance = (qualify_portable_e2fs(portable, output, journal)
            if portable is not None else qualify_system_e2fs(output, journal))
        report.update(status='PASS_CURRENT_TOOL_BINDINGS', qemu_manifest_files=169,
                      qemu_wrapper=identity(wrapper), qemu_binary=identity(binary),
                      qemu_manifest=identity(manifest_path), qemu_bundle_receipt=identity(args.qemu_receipt),
                      qemu_receipt_content=receipt, qemu_receipt_mode=receipt_mode, qemu_complete_bindings=bound,
                      qemu_version=version, e2fs=e2fs, e2fs_dependencies=dependencies,
                      e2fs_provenance=provenance, commands=journal)
        require(verify_payload(root, manifest['files'], 169) == bound, 'QEMU changed during preparation')
        for row in (report['qemu_wrapper'], report['qemu_binary'], report['qemu_manifest'],
                    report['qemu_bundle_receipt'], report['producer'],
                    *(item['tool'] for item in e2fs.values()), *dependencies.values()):
            require(identity(row['path']) == row, 'Tool changed during preparation: ' + row['path'])
        sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
        consumer = importlib.import_module('test_disk_init_wait4_nochild_guest')
        report['unchanged_consumer'] = identity(consumer.__file__)
        report['consumer_readback_passed'] = False; write_json(pending, report)
        binding = consumer.tools_binding(pending, wrapper, binary)
        require(binding['qemu_payloads_fully_reread'] == 169 and binding['guest_executions'] == 0,
                'Consumer did not verify the complete runtime')
        report['consumer_readback_passed'] = True; write_json(pending, report)
        consumer.tools_binding(pending, wrapper, binary)
        require(identity(consumer.__file__) == report['unchanged_consumer'], 'Consumer source changed')
        pending.replace(output / 'report.json')
        return report
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), commands=journal)
        write_json(output / 'report.json', report)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu-runtime', type=Path, required=True)
    parser.add_argument('--qemu-receipt', type=Path, required=True)
    parser.add_argument('--portable-e2fs-runtime', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    result = qualify(parser.parse_args())
    print(json.dumps({key: result[key] for key in ('status', 'qemu_manifest_files',
                     'paused_machine_initializations', 'guest_executions')}, sort_keys=True))


if __name__ == '__main__':
    main()
