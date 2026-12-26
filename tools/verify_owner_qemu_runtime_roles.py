#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind saved QEMU qualification identities to their canonical runtime roles.

The retained v1 qualifier still verifies every signed package and extracted
file. This additive reader checks which artifact each saved role denotes.
It does not change qualification reports or execute a guest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import types

BASE_SOURCE_BYTES = 10955
BASE_SOURCE_SHA256 = '99b2cfe20c600099c7877ee0208adacdcab216c4f4756cda814e4bdf37d71a98'
BINARY_SHA256 = 'd3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
VERSION = 'QEMU emulator version 10.0.13 (Debian 1:10.0.13+ds-0+deb13u1)'
SOURCE_URL = 'https://deb.debian.org/debian/dists/trixie/InRelease'


def require(value, message):
    if not value:
        raise ValueError(message)


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'Duplicate JSON field: ' + key)
            result[key] = value
        return result

    def invalid(value):
        raise ValueError('Non-finite JSON value: ' + value)

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def bind_identity(row, path, role):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'} and
            type(row['path']) is str and type(row['bytes']) is int and row['bytes'] >= 0 and
            type(row['sha256']) is str and re.fullmatch('[0-9a-f]{64}', row['sha256']),
            'Invalid artifact identity for role: ' + role)
    expected = identity(path)
    require(row == expected, 'Artifact does not match canonical role: ' + role)
    return expected


def bind_roles(report, expected_root):
    """Check roles before allowing the retained full verifier to read them."""
    require(type(report) is dict, 'QEMU report must be an object')
    root = Path(expected_root).resolve(strict=True)
    runtime = root / 'runtime'
    require(root.is_dir() and runtime.is_dir() and runtime.resolve(strict=True) == runtime,
            'Runtime directory must be the canonical child of the expected root')
    require(report['root'] == str(root) and report['runtime'] == str(runtime),
            'Saved root/runtime differs from the caller-selected runtime')
    roles = {
        'release': root / 'downloads/InRelease',
        'index': root / 'downloads/Packages.xz',
        'package_plan': root / 'package-plan.json',
        'signature_stdout': root / 'signature.stdout',
        'signature_stderr': root / 'signature.stderr',
        'wrapper': root / 'run-qemu',
        'binary': runtime / 'usr/bin/qemu-system-x86_64',
        'keyring': Path('/usr/share/keyrings/debian-archive-keyring.pgp'),
        'gpg': Path('/usr/bin/gpg'),
        'shell': Path('/bin/sh'),
        'python': Path('/usr/bin/python3'),
    }
    for role, path in roles.items():
        if path.is_relative_to(root):
            require(path.resolve(strict=True) == path, 'Redirected canonical runtime role: ' + role)
    bound = {role: bind_identity(report[role], path, role) for role, path in roles.items()}
    source = report['source']
    bound['source'] = bind_identity(source, source['path'], 'source')
    require(source['bytes'] == BASE_SOURCE_BYTES and source['sha256'] == BASE_SOURCE_SHA256,
            'Retained runtime qualifier source changed')
    require(bound['binary']['path'] == str(runtime / 'usr/bin/qemu-system-x86_64') and
            bound['binary']['sha256'] == BINARY_SHA256,
            'Runtime binary does not denote the qualified QEMU executable')
    binary_row = report['runtime_files'].get('usr/bin/qemu-system-x86_64')
    require(type(binary_row) is dict and binary_row.get('kind') == 'file' and
            binary_row.get('sha256') == BINARY_SHA256 and
            type(binary_row.get('bytes')) is int and binary_row['bytes'] == bound['binary']['bytes'] and
            type(binary_row.get('mode')) is int and binary_row['mode'] & 0o111,
            'Binary role is absent from the qualified executable inventory')
    require(type(report['version']) is str and report['version'].splitlines()[0] == VERSION and
            report['source_url'] == SOURCE_URL, 'QEMU version or signed archive source differs')
    plan = strict_json(Path(bound['package_plan']['path']).read_bytes())
    require(type(report['packages']) is dict and type(plan) is dict and
            type(plan.get('selected')) is dict and set(report['packages']) == set(plan['selected']),
            'Package role inventory differs')
    seen = set()
    for name, package in sorted(report['packages'].items()):
        filename = package['metadata']['Filename']
        require(type(filename) is str and '\\' not in filename,
                'Invalid signed package filename')
        relative = PurePosixPath(filename)
        require(not relative.is_absolute() and '..' not in relative.parts and
                relative.suffix == '.deb', 'Package filename escapes its download role')
        path = root / 'downloads' / relative.name
        require(path.resolve(strict=True) == path and path not in seen,
                'Duplicate or redirected package download role')
        seen.add(path)
        bound['package:' + name] = bind_identity(package['file'], path, 'package:' + name)
    return bound


def verify(report_path, expected_root):
    report_path = Path(report_path).resolve(strict=True)
    before = identity(report_path)
    report = strict_json(report_path.read_bytes())
    roles_before = bind_roles(report, expected_root)
    source_path = Path(roles_before['source']['path'])
    source = source_path.read_bytes()
    require(len(source) == BASE_SOURCE_BYTES and hashlib.sha256(source).hexdigest() == BASE_SOURCE_SHA256,
            'Retained qualifier changed before loading')
    module = types.ModuleType('heptakernel_retained_owner_qemu_qualifier')
    module.__file__ = str(source_path)
    exec(compile(source, str(source_path), 'exec'), module.__dict__)
    require(module.verify(report) == report, 'Retained full runtime verifier did not return its report')
    require(identity(report_path) == before and bind_roles(report, expected_root) == roles_before,
            'QEMU report or bound roles changed during verification')
    return dict(schema='heptakernel.owner-qemu-runtime-role-readback.v1', status='PASS',
                report=before, expected_root=str(Path(expected_root).resolve()),
                source=identity(__file__), bound_roles=roles_before,
                signed_package_count=len(report['packages']),
                extracted_file_count=len(report['runtime_files']),
                retained_full_verifier_ran=True, role_binding_before_and_after=True,
                new_guest_executions=0, qualified_runtime_changed=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True, type=Path)
    parser.add_argument('--expected-root', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    require(not args.output.exists(), 'Readback output already exists')
    result = verify(args.report, args.expected_root)
    with args.output.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(json.dumps({key: result[key] for key in ('status', 'signed_package_count',
          'extracted_file_count', 'retained_full_verifier_ran', 'new_guest_executions')}, sort_keys=True))


if __name__ == '__main__':
    main()
