#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and publish an explicit owned-current image in a separate cache.

The source builder and transport checker run in isolated Python processes.
Each runs again in saved-report mode before a revision becomes current.
This command does not select the default runtime or execute a guest.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from uuid import uuid4

if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned-current publication requires Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from runtime_build_processes import stop_process_group, wait_without_reaping

BUILDER = ROOT / 'tools/build_disk_init_getcwd_owned_current.py'
TRANSPORT = ROOT / 'tools/check_disk_init_getcwd_owned_current_transport.py'
SCHEMA = 'heptakernel.disk-init-getcwd-owned-current-cache.v1'
REVISION_SCHEMA = 'heptakernel.disk-init-getcwd-owned-current-revision.v1'
BUILD_SCHEMA = 'heptakernel.disk-init-getcwd-owned-current-source-build.v1'
PROOF_SCHEMA = 'heptakernel.disk-init-getcwd-owned-current-transport-proof.v1'
COMPILERS = ('core-compiler', 'kernel-compiler-dir', 'views-compiler-dir',
    'subviews-compiler-dir', 'disjoint-compiler-dir', 'capture-compiler-dir',
    'user-frame-compiler-dir', 'irq-compiler-dir', 'vm-views-compiler-dir',
    'user-views-compiler-dir', 'anoncall-compiler-dir', 'bootcall-compiler-dir',
    'timercall-compiler-dir')
CLAIMS = ('runtime_qualified', 'guest_qualified', 'default_runtime_integrated',
          'unified_mixed_profile_gate_claimed')
LINKS = {'report.json': 'current/report.json',
         'image-report.json': 'current/build/image/link-report.json',
         'transport-report.json': 'current/transport/report.json',
         'kernel.elf': 'current/build/image/guest.elf',
         'kernel-multiboot.elf': 'current/build/image/guest32.elf'}


def require(value, message):
    if not value:
        raise ValueError(message)


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, 'Duplicate JSON key: ' + key)
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError('Non-finite JSON value: ' + value)


def read_json(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=pairs,
                      parse_constant=invalid_constant)


def identity(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path and path.is_file()
            and not path.is_symlink(), 'Expected a canonical regular file: ' + str(path))
    digest = hashlib.sha256()
    size = 0
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
            size += len(block)
    return dict(path=str(path), bytes=size, sha256=digest.hexdigest())


def read_receipt(row):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'},
            'File identity fields differ')
    require(type(row['bytes']) is int and row['bytes'] >= 0, 'Invalid file length')
    require(identity(row['path']) == row, 'File identity changed: ' + row['path'])
    return Path(row['path'])


def write_json(path, value):
    path = Path(path)
    temporary = path.with_name('.' + path.name + '.' + uuid4().hex)
    with temporary.open('x') as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def own_sources():
    paths = (Path(__file__).resolve(), ROOT / 'tools/runtime_build_processes.py',
        ROOT / 'tools/disk_init_getcwd_owned_current_runtime.mk',
        ROOT / 'tests/test_disk_init_getcwd_owned_current_cache.py',
        ROOT / 'docs/disk-init-getcwd-owned-current-cache.md')
    return {str(path.relative_to(ROOT)): identity(path) for path in paths}


def tool_inputs():
    return dict(builder=identity(BUILDER), transport=identity(TRANSPORT),
                python=identity(Path(sys.executable).resolve()), sources=own_sources())


def compiler_arguments(args):
    result = []
    for name in COMPILERS:
        value = getattr(args, name.replace('-', '_'))
        require(value is not None, 'Missing compiler: ' + name)
        if name == 'core-compiler':
            found = shutil.which(str(value))
            require(found is not None, 'Core compiler was not found')
            path = Path(found).resolve()
        else:
            path = Path(value).resolve()
            require(path.is_dir(), 'Compiler directory was not found: ' + str(path))
        identity(path if name == 'core-compiler' else path / 'compiler-rebuilt-2')
        result.extend(('--' + name, str(path)))
    return result


def run_logged(argv, directory, name, timeout, *, inputs=None):
    """Retain complete streams and the actual subprocess result on every path."""
    directory = Path(directory)
    started = time.monotonic()
    row = dict(argv=argv, cwd=str(ROOT), status='RUNNING', timeout_seconds=timeout,
               inputs=dict(inputs or {}))
    write_json(directory / (name + '.command.json'), row)
    stdout, stderr = (directory / (name + suffix) for suffix in ('.stdout', '.stderr'))
    interrupted = None
    with stdout.open('xb') as out, stderr.open('xb') as err:
        process = None
        try:
            process = subprocess.Popen(argv, cwd=ROOT, stdin=subprocess.DEVNULL,
                stdout=out, stderr=err, start_new_session=True)
            wait_without_reaping(process, timeout)
            # End all owned background writers before publishing complete logs,
            # preserving this completed leader's status for both exit 0 and
            # failure. Its unreaped PID is still authority for group cleanup.
            stop_process_group(process)
            code = process.wait()
        except subprocess.TimeoutExpired:
            row['process_group_termination_requested'] = stop_process_group(process)
            code = 124
            row['timeout_expired'] = True
            row['child_exit_code'] = process.returncode
        except OSError as error:
            if process is not None:
                row['process_group_termination_requested'] = stop_process_group(process)
                row['child_exit_code'] = process.returncode
            code = 127
            err.write((str(error) + '\n').encode())
        except BaseException as error:
            if process is not None:
                row['process_group_termination_requested'] = stop_process_group(process)
                row['child_exit_code'] = process.returncode
            code = 130
            row['interruption'] = repr(error)
            interrupted = error
    row.update(status='PASS' if code == 0 else 'FAIL', exit_code=code,
               seconds=time.monotonic() - started, stdout=identity(stdout), stderr=identity(stderr))
    write_json(directory / (name + '.status.json'), row)
    if interrupted is not None:
        raise interrupted
    if code:
        print(json.dumps(dict(stage=name, exit_code=code, evidence=str(directory),
            stderr_tail=stderr.read_bytes()[-32768:].decode('utf-8', errors='replace'))),
            file=sys.stderr, flush=True)
        raise ValueError('Owned-current ' + name + ' failed; evidence: ' + str(directory))
    return row


def command(tool, *arguments):
    return [sys.executable, '-I', '-S', '-B', str(tool), *map(str, arguments)]


def build_stages(revision, arguments):
    return (
        ('build-source', command(BUILDER, *arguments, '--output', revision / 'build'), 5400),
        ('verify-source', command(BUILDER, '--verify-only', revision / 'build/report.json'), 1800),
        ('build-transport', command(TRANSPORT, '--image-report', revision / 'build/image/link-report.json',
                                    '--output', revision / 'transport'), 1800),
        ('verify-transport', command(TRANSPORT, '--verify-only', revision / 'transport/report.json'), 1800),
    )


def child_chain(output):
    """Bind the new source and transport reports without an old-runtime projection."""
    output = Path(output)
    build_path, proof_path = output / 'build/report.json', output / 'transport/report.json'
    build, proof = read_json(build_path), read_json(proof_path)
    require(build.get('schema') == BUILD_SCHEMA and build.get('status') == 'BUILT'
            and build.get('stage') == 'complete', 'The source build did not complete')
    require(build.get('output') == str(output / 'build'), 'Source build belongs to another revision')
    require(proof.get('schema') == PROOF_SCHEMA and proof.get('status') == 'PASS'
            and proof.get('output') == str(output / 'transport'), 'Transport belongs to another revision')
    for document in (build, proof):
        require(all(document.get(name) is False for name in CLAIMS), 'Unsupported child qualification')
        require(document.get('full_linux_acceptance') == 'HOLD', 'Child Linux acceptance changed')
    require(build.get('built_from_source') is True and build.get('all_sources_and_children_reread') is True,
            'Source producer or complete readback is missing')
    require(type(build.get('linked_object_count')) is int and build['linked_object_count'] == 102,
            'Source build is not a 102-object image')
    require(proof.get('complete_current_image_verified') is True and
            proof.get('all_sources_and_inputs_reread') is True, 'Transport prerequisites are missing')
    for name in ('compiler_invocations', 'linker_invocations', 'guest_executions',
                 'native_executions', 'privileged_host_executions'):
        require(type(proof.get(name)) is int and proof[name] == 0, 'Transport execution scope changed')
    image_row = build['children']['image']
    require(image_row['path'] == str(output / 'build/image/link-report.json') and
            proof.get('image_report') == image_row, 'Transport uses a different image report')
    image = read_json(read_receipt(image_row))
    require(image.get('schema') == 'heptakernel.disk-init-getcwd-owned-current-linked-image.v1'
            and image.get('status') == 'LINKED', 'Current image schema or status differs')
    for name, filename in (('linked', 'guest.elf'), ('image', 'guest32.elf')):
        require(image[name] == build[name] and image[name]['path'] == str(output / 'build/image' / filename),
                'Published image is not the actual source build')
        read_receipt(image[name])
    return dict(source_build=identity(build_path), transport=identity(proof_path),
                image_report=image_row, linked=image['linked'], image=image['image'])


def check_revision(path):
    path = Path(path).resolve()
    report = read_json(path)
    output = path.parent
    require(report.get('schema') == REVISION_SCHEMA and report.get('status') == 'BUILT',
            'Expected an owned-current revision, not a legacy runtime report')
    require(path.name == 'report.json' and report.get('output') == str(output), 'Revision path differs')
    require(all(report.get(name) is False for name in CLAIMS), 'Unsupported revision qualification')
    require(report.get('full_linux_acceptance') == 'HOLD', 'Revision Linux acceptance differs')
    require(type(report.get('guest_executions')) is int and report['guest_executions'] == 0,
            'Publication does not execute guests')
    require(report.get('four_independent_cli_stages') is True, 'Independent subprocess stages are missing')
    require(report.get('tools') == tool_inputs(), 'Publication implementation or interpreter changed')
    require(report.get('children') == child_chain(output), 'Revision child identities changed')
    request = read_json(output / 'request.json')
    require(report.get('request') == identity(output / 'request.json') and request.get('schema') == SCHEMA
            and request.get('repository') == str(ROOT) and request.get('tools') == report['tools'],
            'Revision request changed')
    arguments = request.get('compiler_arguments')
    require(type(arguments) is list and len(arguments) == 2 * len(COMPILERS) and
            arguments[::2] == ['--' + name for name in COMPILERS] and
            all(type(value) is str and Path(value).is_absolute() and str(Path(value).resolve()) == value
                for value in arguments[1::2]), 'Compiler argument inventory differs')
    built = read_json(report['children']['source_build']['path'])
    require(built.get('compiler_arguments') == dict(zip(COMPILERS, arguments[1::2], strict=True)),
            'Source build used different compiler arguments')
    stages = report.get('stages')
    require(type(stages) is list and len(stages) == 4, 'Four actual subprocess records are required')
    pinned = {}
    for row, (name, argv, timeout) in zip(stages, build_stages(output, arguments), strict=True):
        require(type(row) is dict and row.get('argv') == argv and row.get('cwd') == str(ROOT)
                and row.get('timeout_seconds') == timeout and row.get('status') == 'PASS'
                and type(row.get('exit_code')) is int and row['exit_code'] == 0 and row.get('inputs') == pinned,
                'Subprocess stage result differs: ' + name)
        require(type(row.get('seconds')) in (int, float) and row['seconds'] >= 0,
                'Invalid subprocess duration: ' + name)
        require(read_json(output / (name + '.status.json')) == row, 'Retained subprocess result changed')
        require(read_json(output / (name + '.command.json')) ==
                dict(argv=argv, cwd=str(ROOT), status='RUNNING', timeout_seconds=timeout, inputs=pinned),
                'Retained subprocess command changed')
        for stream in ('stdout', 'stderr'):
            require(row[stream]['path'] == str(output / (name + '.' + stream)), 'Subprocess stream path differs')
            read_receipt(row[stream])
        if name == 'build-source':
            pinned['source_build'] = report['children']['source_build']
        elif name == 'build-transport':
            pinned['transport'] = report['children']['transport']
    return report


def verify_revision(path, logs, *, expected_request=None):
    path = Path(path).resolve()
    logs = Path(logs)
    logs.mkdir(parents=True, exist_ok=False)
    result = dict(status='FAIL', path=str(path), guest_executions=0, compiler_invocations=0,
                  original_verifiers_reexecuted=False, stages=[])
    try:
        before = identity(path)
        result['revision'] = before
        if expected_request is not None:
            stored_request = read_json(path.parent / 'request.json')
            if stored_request != expected_request:
                result.update(status='MISS', cache_request_match=False)
                return None
        report = check_revision(path)
        for name, tool, child in (('verify-source', BUILDER, 'source_build'),
                                   ('verify-transport', TRANSPORT, 'transport')):
            result['stages'].append(run_logged(command(tool, '--verify-only',
                report['children'][child]['path']), logs, name, 1800,
                inputs={'revision': before, child: report['children'][child]}))
        require(identity(path) == before and check_revision(path) == report,
                'Revision changed during saved verification')
        result.update(status='PASS', original_verifiers_reexecuted=True)
        return path
    except BaseException as error:
        result['error'] = repr(error)
        raise
    finally:
        write_json(logs / 'report.json', result)


def link_atomic(path, target):
    temporary = path.with_name('.' + path.name + '.' + uuid4().hex)
    temporary.symlink_to(target)
    os.replace(temporary, path)


def check_links(output):
    for name, target in LINKS.items():
        path = output / name
        require((not path.exists() and not path.is_symlink()) or
                (path.is_symlink() and os.readlink(path) == target),
                'Refusing an unmanaged publication path: ' + str(path))


def publish(output, revision):
    check_links(output)
    for name, target in LINKS.items():
        path = output / name
        if not path.is_symlink():
            link_atomic(path, target)
    link_atomic(output / 'current', str(revision.relative_to(output)))


def ensure(args):
    arguments = compiler_arguments(args)
    request = dict(schema=SCHEMA, repository=str(ROOT), compiler_arguments=arguments, tools=tool_inputs())
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    with (output / '.build.lock').open('a+b') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        marker = output / 'cache-format.json'
        if marker.exists():
            require(read_json(marker) == {'schema': SCHEMA}, 'This is not an owned-current cache')
        else:
            require({p.name for p in output.iterdir()} == {'.build.lock'}, 'Output is not an empty cache')
            write_json(marker, dict(schema=SCHEMA))
        check_links(output)
        revisions = output / 'revisions'
        revisions.mkdir(exist_ok=True)
        current = output / 'current'
        if current.exists() or current.is_symlink():
            require(current.is_symlink(), 'Current revision must be a managed link')
            selected = current.resolve()
            require(selected.parent == revisions.resolve(), 'Current revision is outside this cache')
            if not args.force_rebuild:
                try:
                    verified = verify_revision(selected / 'report.json',
                        output / 'verification' / uuid4().hex, expected_request=request)
                except (OSError, ValueError, KeyError) as error:
                    print('Retaining failed cache verification: ' + str(error), file=sys.stderr, flush=True)
                else:
                    if verified is not None:
                        publish(output, selected)
                        return verified
        revision = revisions / uuid4().hex
        revision.mkdir()
        write_json(revision / 'request.json', request)
        results = []
        pinned = {}
        stage = 'prepare'
        try:
            for stage, argv, timeout in build_stages(revision, arguments):
                for row in pinned.values():
                    read_receipt(row)
                results.append(run_logged(argv, revision, stage, timeout, inputs=pinned))
                for row in pinned.values():
                    read_receipt(row)
                if stage == 'build-source':
                    pinned['source_build'] = identity(revision / 'build/report.json')
                elif stage == 'build-transport':
                    pinned['transport'] = identity(revision / 'transport/report.json')
            require(tool_inputs() == request['tools'], 'Publication sources changed during build')
            children = child_chain(revision)
            require(all(children[name] == row for name, row in pinned.items()),
                    'A verified child report changed before publication')
            report = dict(schema=REVISION_SCHEMA, status='BUILT', output=str(revision),
                children=children, tools=request['tools'], request=identity(revision / 'request.json'),
                stages=results, four_independent_cli_stages=True, guest_executions=0,
                full_linux_acceptance='HOLD', **dict.fromkeys(CLAIMS, False))
            write_json(revision / 'report.json', report)
            check_revision(revision / 'report.json')
            publish(output, revision)
            return revision / 'report.json'
        except BaseException as error:
            write_json(revision / 'failure.json', dict(status='FAIL', stage=stage,
                error=repr(error), completed_stages=results, pinned_children=pinned,
                publication_completed=False))
            raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in COMPILERS:
        parser.add_argument('--' + name)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--output', type=Path)
    choice.add_argument('--runtime-report', type=Path)
    parser.add_argument('--verification-output', type=Path)
    parser.add_argument('--force-rebuild', action='store_true')
    args = parser.parse_args(argv)
    values = [getattr(args, name.replace('-', '_')) for name in COMPILERS]
    if args.runtime_report:
        if any(value is not None for value in values) or args.force_rebuild:
            parser.error('saved verification accepts no compiler or rebuild arguments')
        if args.verification_output is None:
            args.verification_output = ROOT / 'build/disk-init-getcwd-owned-current-verification' / uuid4().hex
    elif any(value is None for value in values) or args.verification_output is not None:
        parser.error('building requires all thirteen compiler arguments and no --verification-output')
    try:
        path = (verify_revision(args.runtime_report, args.verification_output.resolve())
                if args.runtime_report else ensure(args))
        print(json.dumps(dict(status='VERIFIED', report=identity(path), guest_executions=0,
              verification_output=str(args.verification_output.resolve()) if args.runtime_report else None,
              default_runtime_integrated=False, full_linux_acceptance='HOLD'), sort_keys=True))
    except (OSError, ValueError, KeyError) as error:
        print('owned-current publication: ' + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
