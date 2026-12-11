#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a separately pinned upstream Linux shmem reference kernel.

The source checkout, task-local build dependencies and old reference build
must already exist. This command installs no host packages, changes no source
checkout and runs no guest. The old network profile remains a distinct input.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import difflib
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
SOURCE_COMMIT = '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
SOURCE_TREE = 'd07c331ebf5acbde9ebf9caea9eac6e33b07ad77'
SOURCE_TAG = '8310b43a724c54668eeaa6860234078a7886915a'
BASE_KERNEL_SHA = '501c81eb614860681bf8156a5aa01ac35390434628c3e2a2548ade9682c4a77b'
BASE_CONFIG_SHA = '97bb8e60bea3927ac244bf833ecf8b9d7fbf99f2c9710d8ba49804c1e17f7449'
FRAGMENT = ROOT / 'tests/linux_reference/shmem_exec.config'
LOCK = ROOT / 'compatibility/linux-shmem-reference-lock.json'
RETAINED_ARTIFACTS = (
    '.config', 'arch/x86/boot/bzImage', 'include/config/kernel.release', 'proposed-lock.json',
    'evidence/tracked-source-tree.ls-tree.z', 'evidence/original-network.config',
    'evidence/requested-fragment.config', 'evidence/requested.config',
    'evidence/resolved.config', 'evidence/resolved-config.diff', 'evidence/dependencies-receipt.json',
    'evidence/00-olddefconfig.stdout', 'evidence/00-olddefconfig.stderr',
    'evidence/01-bzImage.stdout', 'evidence/01-bzImage.stderr',
)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def dump(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')


def git(source, *args):
    return subprocess.run(['git', '-C', str(source), *args], check=True,
                          capture_output=True).stdout


def source_identity(source):
    identities = git(source, 'rev-parse', 'HEAD', 'HEAD^{tree}', 'v7.3.4').decode().splitlines()
    assert identities == [SOURCE_COMMIT, SOURCE_TREE, SOURCE_TAG], identities
    assert not git(source, 'status', '--porcelain=v1', '--untracked-files=normal'), 'source checkout is not clean'
    tree = git(source, 'ls-tree', '-rz', '--full-tree', 'HEAD')
    return {
        'commit': identities[0], 'tree': identities[1], 'tag_object': identities[2],
        'version': '7.3.4', 'tracked_tree_records': tree.count(b'\0'),
        'tracked_tree_sha256': hashlib.sha256(tree).hexdigest(),
        'git_worktree_clean': True,
        'commit_epoch': int(git(source, 'show', '-s', '--format=%ct', 'HEAD').strip()),
    }, tree


def config_values(text):
    values = {}
    for line in text.splitlines():
        if line.startswith('CONFIG_') and '=' in line:
            key, value = line.split('=', 1)
            values[key] = value
        elif line.startswith('# CONFIG_') and line.endswith(' is not set'):
            values[line[2:-11]] = 'n'
    return values


def apply_fragment(original, requested):
    lines = original.splitlines()
    for key, value in requested.items():
        replaced = False
        for i, line in enumerate(lines):
            if line.startswith(key + '=') or line == '# ' + key + ' is not set':
                assert not replaced, ('duplicate configuration symbol', key)
                lines[i] = key + '=' + value
                replaced = True
        if not replaced:
            lines.append(key + '=' + value)
    return '\n'.join(lines) + '\n'


def tool_record(path):
    path = Path(path).resolve()
    assert path.is_file(), path
    return {'path': str(path), 'bytes': path.stat().st_size, 'sha256': sha(path)}


def verify_retained_artifacts(directory, records):
    assert set(records) == set(RETAINED_ARTIFACTS), 'retained build artifact closure differs'
    for relative, record in records.items():
        path = directory / relative
        assert path.is_file() and not path.is_symlink(), relative
        assert set(record) == {'bytes', 'sha256'}, relative
        assert path.stat().st_size == record['bytes'] and sha(path) == record['sha256'], relative


def build(args):
    source, dependencies, base = (p.resolve() for p in
                                 (args.linux_root, args.dependencies_root, args.base_build))
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    evidence = output / 'evidence'
    evidence.mkdir()
    report_path = output / 'reference-build-report.json'
    inputs = {str(p.relative_to(ROOT)): sha(p) for p in
              (Path(__file__).resolve(), FRAGMENT, ROOT / 'compatibility/linux-source-lock.json')}
    report = {'schema': 'heptakernel.linux-shmem-reference-build.v1', 'status': 'FAIL',
              'scope': 'Upstream Linux reference build only; no HIA or runtime qualification.',
              'reference_only': True, 'runtime_qualification': False,
              'source_inputs': inputs, 'commands': [], 'candidate': args.candidate,
              'old_network_profile_modified': False, 'host_packages_installed': False,
              'guest_executions': 0}

    def save():
        dump(report_path, report)

    def run(command, label, env):
        index = len(report['commands'])
        stdout, stderr = (evidence / f'{index:02d}-{label}.{suffix}' for suffix in ('stdout', 'stderr'))
        row = {'command': [str(x) for x in command], 'cwd': str(ROOT),
               'stdout': str(stdout), 'stderr': str(stderr),
               'stdout_relative': str(stdout.relative_to(output)),
               'stderr_relative': str(stderr.relative_to(output))}
        report['commands'].append(row)
        save()
        start = time.monotonic()
        with stdout.open('wb') as out, stderr.open('wb') as err:
            process = subprocess.run(row['command'], cwd=ROOT, env=env,
                                     stdout=out, stderr=err)
        row.update(returncode=process.returncode, seconds=time.monotonic() - start,
                   stdout_sha256=sha(stdout), stderr_sha256=sha(stderr))
        save()
        if process.returncode:
            raise RuntimeError(f'{label} exited {process.returncode}; see {stderr}')

    save()
    try:
        expected = None if args.candidate else json.loads(LOCK.read_text())
        baseline = json.loads((ROOT / 'compatibility/linux-source-lock.json').read_text())['linux']
        assert baseline['commit'] == SOURCE_COMMIT and baseline['tag_object'] == SOURCE_TAG
        identity, tree = source_identity(source)
        report['linux_source'] = identity
        (evidence / 'tracked-source-tree.ls-tree.z').write_bytes(tree)
        base_config = base / '.config'
        base_kernel = base / 'arch/x86/boot/bzImage'
        assert sha(base_config) == BASE_CONFIG_SHA and sha(base_kernel) == BASE_KERNEL_SHA
        report['base_reference'] = {'config_sha256': BASE_CONFIG_SHA, 'kernel_sha256': BASE_KERNEL_SHA}
        original = base_config.read_text()
        requested = config_values(FRAGMENT.read_text())
        assert requested == {'CONFIG_SHMEM': 'y', 'CONFIG_TMPFS': 'y', 'CONFIG_MEMFD_CREATE': 'y'}
        assert config_values(original)['CONFIG_SHMEM'] == 'n'
        assert config_values(original)['CONFIG_MEMFD_CREATE'] == 'n'
        (evidence / 'original-network.config').write_bytes(base_config.read_bytes())
        (evidence / 'requested-fragment.config').write_bytes(FRAGMENT.read_bytes())
        (output / '.config').write_text(apply_fragment(original, requested))
        (evidence / 'requested.config').write_bytes((output / '.config').read_bytes())

        path = str(dependencies / 'usr/bin') + ':/usr/local/bin:/usr/bin:/bin'
        env = {'PATH': path, 'LC_ALL': 'C', 'TZ': 'UTC', 'SHELL': '/bin/sh',
               'BISON_PKGDATADIR': str(dependencies / 'usr/share/bison'),
               'M4': str(dependencies / 'usr/bin/m4'),
               'LD_LIBRARY_PATH': str(dependencies / 'usr/lib/x86_64-linux-gnu'),
               'SOURCE_DATE_EPOCH': str(identity['commit_epoch']),
               'KBUILD_BUILD_USER': 'heptakernel-reference',
               'KBUILD_BUILD_HOST': 'pinned-linux-shmem', 'KBUILD_BUILD_VERSION': '1',
               'KBUILD_BUILD_TIMESTAMP': datetime.fromtimestamp(identity['commit_epoch'], timezone.utc).strftime('%a %b %d %H:%M:%S UTC %Y')}
        report['build_environment'] = env
        tools = {}
        for name in ('make', 'gcc', 'ld', 'as', 'ar', 'nm', 'objcopy', 'objdump',
                     'perl', 'bison', 'flex', 'bc', 'm4', 'openssl'):
            located = shutil.which(name, path=path)
            assert located, ('missing build tool', name)
            tools[name] = tool_record(located)
        for name in ('cc1', 'collect2'):
            located = subprocess.run([tools['gcc']['path'], '-print-prog-name=' + name],
                                     env=env, capture_output=True, check=True).stdout.decode().strip()
            tools[name] = tool_record(located)
        report['tools'] = tools
        package_receipt = args.dependencies_receipt.resolve()
        receipt = json.loads(package_receipt.read_text())
        assert receipt['status'] == 'EXTRACTED' and receipt['host_packages_installed'] is False
        assert Path(receipt['destination']).resolve() == dependencies
        for package in receipt['packages']:
            assert sha(package['file']) == package['sha256']
        report['dependencies_receipt'] = {'path': str(package_receipt), 'sha256': sha(package_receipt),
                                          'packages': receipt['packages']}
        shutil.copyfile(package_receipt, evidence / 'dependencies-receipt.json')
        report['dependency_files'] = {
            str(p.relative_to(dependencies)): {'sha256': sha(p), 'bytes': p.stat().st_size}
            for p in sorted(dependencies.rglob('*')) if p.is_file() and not p.is_symlink()}
        common = [tools['make']['path'], '-C', str(source), 'O=' + str(output), 'ARCH=x86_64',
                  'CC=' + tools['gcc']['path'], 'HOSTCC=' + tools['gcc']['path'],
                  'HOSTCFLAGS=-isystem ' + str(dependencies / 'usr/include'),
                  'HOSTLDFLAGS=-L' + str(dependencies / 'usr/lib/x86_64-linux-gnu'),
                  'LOCALVERSION=']
        run([*common, 'olddefconfig'], 'olddefconfig', env)
        resolved = (output / '.config').read_text()
        values = config_values(resolved)
        for key, wanted in requested.items():
            assert values.get(key) == wanted, (key, values.get(key))
        for key in ('CONFIG_BINFMT_ELF', 'CONFIG_PROC_FS', 'CONFIG_BLK_DEV_INITRD',
                    'CONFIG_RD_GZIP', 'CONFIG_X86_64', 'CONFIG_MMU', 'CONFIG_X86_IOPL_IOPERM'):
            assert values.get(key) == 'y', key
        (evidence / 'resolved.config').write_text(resolved)
        difference = ''.join(difflib.unified_diff(original.splitlines(True), resolved.splitlines(True),
                              fromfile='original-network.config', tofile='resolved-shmem.config'))
        (evidence / 'resolved-config.diff').write_text(difference)
        prior = config_values(original)
        report['config_changes'] = {key: {'before': prior.get(key), 'after': values.get(key)}
                                    for key in sorted(prior.keys() | values.keys())
                                    if prior.get(key) != values.get(key)}
        report['resolved_config_sha256'] = sha(output / '.config')
        save()
        run([*common, '-j' + str(args.jobs), 'bzImage'], 'bzImage', env)
        kernel = output / 'arch/x86/boot/bzImage'
        release = (output / 'include/config/kernel.release').read_text().strip()
        assert release == '7.3.4', release
        assert sha(output / '.config') == report['resolved_config_sha256']
        assert sha(base_config) == BASE_CONFIG_SHA and sha(base_kernel) == BASE_KERNEL_SHA
        final_identity, final_tree = source_identity(source)
        assert final_identity == identity and final_tree == tree
        assert inputs == {p: sha(ROOT / p) for p in inputs}
        assert all(sha(row['path']) == row['sha256'] for row in tools.values())
        for relative, row in report['dependency_files'].items():
            assert sha(dependencies / relative) == row['sha256'], relative
        for row in report['commands']:
            assert sha(row['stdout']) == row['stdout_sha256'] and sha(row['stderr']) == row['stderr_sha256']
        proposed = {'schema': 'heptakernel.linux-shmem-reference-lock.v1',
                    'linux': identity, 'base_reference': report['base_reference'],
                    'configuration_fragment_sha256': sha(FRAGMENT),
                    'configuration_sha256': sha(output / '.config'),
                    'bzImage_sha256': sha(kernel), 'bzImage_bytes': kernel.stat().st_size,
                    'kernel_release': release, 'config_changes': report['config_changes'],
                    'compiler_sha256': tools['gcc']['sha256'], 'linker_sha256': tools['ld']['sha256'],
                    'reference_only': True, 'runtime_qualification': False}
        dump(output / 'proposed-lock.json', proposed)
        if expected is not None:
            assert proposed == expected, 'rebuilt reference does not match published lock'
        report['retained_artifacts'] = {relative: {
            'bytes': (output / relative).stat().st_size, 'sha256': sha(output / relative)}
            for relative in RETAINED_ARTIFACTS}
        verify_retained_artifacts(output, report['retained_artifacts'])
        report.update(status='PASS', bzImage=tool_record(kernel), kernel_release=release,
                      source_and_build_inputs_reread=True, proposed_lock_sha256=sha(output / 'proposed-lock.json'),
                      retained_artifacts_reread=True, published_lock_matched=expected is not None)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    return report


def validate_reference(directory):
    """Bind retained build provenance and actual image/config to the release.

    This consumes the published build receipt. It does not claim to rerun the
    historical compiler or inspect the historical host from a later machine.
    Runtime observers separately bind their own QEMU, init and workload bytes.
    """
    directory = Path(directory).resolve()
    lock = json.loads(LOCK.read_text())
    report = json.loads((directory / 'reference-build-report.json').read_text())
    assert lock['schema'] == 'heptakernel.linux-shmem-reference-lock.v1'
    assert report['schema'] == 'heptakernel.linux-shmem-reference-build.v1'
    assert lock['reference_only'] is True and lock['runtime_qualification'] is False
    assert report['reference_only'] is True and report['runtime_qualification'] is False
    assert report['status'] == 'PASS' and report['source_and_build_inputs_reread'] is True
    assert report['published_lock_matched'] is True and report['retained_artifacts_reread'] is True
    verify_retained_artifacts(directory, report['retained_artifacts'])
    assert report['linux_source'] == lock['linux']
    assert (lock['linux']['commit'], lock['linux']['tree'], lock['linux']['tag_object']) == (
        SOURCE_COMMIT, SOURCE_TREE, SOURCE_TAG)
    assert report['base_reference'] == lock['base_reference'] == {
        'config_sha256': BASE_CONFIG_SHA, 'kernel_sha256': BASE_KERNEL_SHA}
    assert report['config_changes'] == lock['config_changes']
    assert report['tools']['gcc']['sha256'] == lock['compiler_sha256']
    assert report['tools']['ld']['sha256'] == lock['linker_sha256']
    assert report['source_inputs'] == {str(p.relative_to(ROOT)): sha(p) for p in
        (Path(__file__).resolve(), FRAGMENT, ROOT / 'compatibility/linux-source-lock.json')}
    assert sha(FRAGMENT) == lock['configuration_fragment_sha256']
    kernel, config = directory / 'arch/x86/boot/bzImage', directory / '.config'
    assert sha(kernel) == lock['bzImage_sha256'] == report['bzImage']['sha256']
    assert kernel.stat().st_size == lock['bzImage_bytes'] == report['bzImage']['bytes']
    assert sha(config) == lock['configuration_sha256'] == report['resolved_config_sha256']
    assert (directory / 'include/config/kernel.release').read_text().strip() == lock['kernel_release'] == '7.3.4'
    values = config_values(config.read_text())
    assert all(values[key] == 'y' for key in ('CONFIG_SHMEM', 'CONFIG_TMPFS', 'CONFIG_MEMFD_CREATE'))
    assert json.loads((directory / 'proposed-lock.json').read_text()) == lock
    assert sha(directory / 'proposed-lock.json') == report['proposed_lock_sha256']
    evidence = directory / 'evidence'
    assert sha(evidence / 'tracked-source-tree.ls-tree.z') == lock['linux']['tracked_tree_sha256']
    assert (evidence / 'tracked-source-tree.ls-tree.z').read_bytes().count(b'\0') == lock['linux']['tracked_tree_records']
    assert sha(evidence / 'original-network.config') == BASE_CONFIG_SHA
    assert sha(evidence / 'requested-fragment.config') == sha(FRAGMENT)
    assert (evidence / 'resolved.config').read_bytes() == config.read_bytes()
    original = (evidence / 'original-network.config').read_text()
    resolved = config.read_text()
    assert (evidence / 'requested.config').read_text() == apply_fragment(original, config_values(FRAGMENT.read_text()))
    assert (evidence / 'resolved-config.diff').read_text() == ''.join(difflib.unified_diff(
        original.splitlines(True), resolved.splitlines(True),
        fromfile='original-network.config', tofile='resolved-shmem.config'))
    receipt_path = evidence / 'dependencies-receipt.json'
    assert sha(receipt_path) == report['dependencies_receipt']['sha256']
    receipt = json.loads(receipt_path.read_text())
    assert receipt['status'] == 'EXTRACTED' and receipt['host_packages_installed'] is False
    assert receipt['packages'] == report['dependencies_receipt']['packages']
    assert len(report['commands']) == 2
    for index, (row, label) in enumerate(zip(report['commands'], ('olddefconfig', 'bzImage'))):
        assert row['returncode'] == 0 and row['command'][-1] == label
        for suffix in ('stdout', 'stderr'):
            relative = f'evidence/{index:02d}-{label}.{suffix}'
            assert row[suffix + '_relative'] == relative
            assert row[suffix + '_sha256'] == report['retained_artifacts'][relative]['sha256']
    return {'lock_sha256': sha(LOCK), 'build_report_sha256': sha(directory / 'reference-build-report.json'),
            'bzImage_sha256': sha(kernel), 'configuration_sha256': sha(config),
            'linux_commit': SOURCE_COMMIT, 'kernel_release': '7.3.4',
            'build_receipt_and_actual_artifacts_bound': True,
            'retained_build_artifacts_reread': len(RETAINED_ARTIFACTS),
            'runtime_qualification': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--linux-root', type=Path, required=True)
    parser.add_argument('--dependencies-root', type=Path, required=True)
    parser.add_argument('--dependencies-receipt', type=Path, required=True)
    parser.add_argument('--base-build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=2)
    parser.add_argument('--candidate', action='store_true', help='Write a proposed lock instead of requiring the published one.')
    args = parser.parse_args()
    assert 1 <= args.jobs <= 64
    report = build(args)
    print(json.dumps({'status': report['status'], 'kernel_release': report['kernel_release'],
                      'bzImage_sha256': report['bzImage']['sha256'],
                      'report': str(args.output.resolve() / 'reference-build-report.json')}))


if __name__ == '__main__':
    main()
