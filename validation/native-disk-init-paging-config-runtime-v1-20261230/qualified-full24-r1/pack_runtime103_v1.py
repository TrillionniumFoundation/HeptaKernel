#!/usr/bin/env python3
"""Freeze only completed runtime103 evidence and read back the complete capsule."""
from __future__ import annotations

import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import time

WORK = Path('/home/qian-qi/heptakernel-0095-work')
ROOT = WORK / 'HeptaKernel'
OUTPUT = WORK / 'runtime103-delivery-v1'
PUBLISH_REL = 'validation/native-disk-init-paging-config-runtime-v1-20261230/qualified-full24-r1'
DELIVERY = OUTPUT / 'publish' / PUBLISH_REL
FROZEN = '450a7dafa9d8e6957291b7597082ba612afea89d'
READBACK = WORK / 'capsule-readback-runtime103-v1.py'
PART_LIMIT = 8388480
BLOCK = 1024 * 1024
TREES = (
    'cold-memory-v1/runtime103', 'cold-memory-v1/execution103', 'cold-memory-v1/replay103',
    'production-baseline-r3/runtime101', 'production-baseline-r3/configuration',
    'production-runtime102-r4', 'production-baseline/toolchains',
    'memory-paging-component-v1', 'qualified-qemu',
)
STAGES = ('verify-baseline102', 'verify-toolchains', 'compose-runtime103',
          'binding-controls103', 'data-controls103', 'execution103', 'replay103')
FIXED = (
    'production-baseline-r3/configuration-replay.json',
    'memory-paging-component-replay-v1.json', 'production-baseline-r4/report.json',
    'cold-memory-v1/binding-controls103.json', 'cold-memory-v1/data-controls103.json',
    *tuple('cold-memory-v1/' + stage + '.' + stream for stage in STAGES for stream in ('stdout', 'stderr')),
)
EXPECTED = {
    'cold-memory-v1/runtime103/report.json': '1f49c203662d3f62f45e84f89b847812160618a2d83dfafebe5ae24b3ff6a613',
    'cold-memory-v1/execution103/report.json': '5c7b27eb512dc4f7805537b90f839eda44a0e3b30cc453f704a22cbc7a46de8c',
    'cold-memory-v1/replay103/report.json': 'd986748a7c3829ce7b18df95c4abf92b8b235b800e2fcb8706bd226f0078071e',
    'production-runtime102-r4/report.json': 'f70ad3e79cabeb563b81f5870b26b4d8f411515f195a96b137b9336f9b6509af',
    'production-baseline-r4/report.json': 'f4eb54e61c323ebce4128961d4f51eb27481a18ac718e69f5b297c22de8abb10',
    'production-baseline-r3/runtime101/report.json': 'd01ed014f3a9c28a7e9c4d0b8759d5d8693c71ef7cee97cf8030d460acde21c0',
    'production-baseline/toolchains/report.json': 'b3a5855a56b61a5a6a68622097d3cae394b0c950d771d0a1ed1c8b46914d46b2',
    'memory-paging-component-v1/report.json': 'ba8e7eacbdc95629255b9c7ef8206a4f3e0977e76e91ece872a0074639fef70f',
    'memory-paging-component-replay-v1.json': 'f40a8de38c437bce93084ae288846843dda39e55a39ff3ea5eabcc2d52167116',
    'qualified-qemu/report.json': 'a3b5e84ba03778b77e41d1a5190dd5b580e4dc084322f1aebf029ee18a24a9a1',
}


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def read(path):
    return json.loads(Path(path).read_bytes())


def identity(path):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=True), 'canonical regular input required')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode), 'regular input required')
        digest, total = hashlib.sha256(), 0
        while block := stream.read(BLOCK):
            digest.update(block)
            total += len(block)
        after = os.fstat(stream.fileno())
    fields = ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_mtime_ns', 'st_ctime_ns')
    require(all(getattr(before, k) == getattr(after, k) for k in fields), 'input changed while hashing')
    require(total == before.st_size, 'input length changed')
    return dict(path=str(path), bytes=total, sha256=digest.hexdigest(), mode=stat.S_IMODE(before.st_mode))


def checked(path, expected):
    current = identity(path)
    require(all(current[k] == expected[k] for k in ('bytes', 'sha256')), 'bound input identity mismatch: ' + str(path))
    if 'mode' in expected:
        require(current['mode'] == expected['mode'], 'bound input mode mismatch: ' + str(path))
    if 'path' in expected and Path(expected['path']).is_absolute():
        require(current['path'] == expected['path'], 'bound input absolute path mismatch')
    return current


def put(path, value):
    with Path(path).open('xb') as stream:
        stream.write(encoded(value))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def git_snapshot():
    env = dict(os.environ, LC_ALL='C', LANG='C', GIT_TERMINAL_PROMPT='0', GIT_OPTIONAL_LOCKS='0', GIT_NO_LAZY_FETCH='1')
    for key in tuple(env):
        if key.startswith('GIT_TRACE') or key == 'GIT_CURL_VERBOSE':
            env.pop(key)
    argv = ['/usr/bin/git', '--no-optional-locks', '-c', 'gc.auto=0']
    head = subprocess.run(argv + ['rev-parse', 'HEAD'], cwd=ROOT, env=env, capture_output=True, timeout=60)
    require(head.returncode == 0 and head.stdout.decode('ascii').strip() == FROZEN, 'frozen source HEAD changed')
    clean = subprocess.run(argv + ['status', '--porcelain=v1', '--untracked-files=no'], cwd=ROOT, env=env, capture_output=True, timeout=60)
    require(clean.returncode == 0 and clean.stdout == b'', 'active tracked source is not clean')
    return {'head': FROZEN, 'tracked_clean': True}


def scan_paths(files):
    members = {}

    def add(path):
        require(path.is_relative_to(WORK) and path == path.resolve(strict=True), 'noncanonical/outside payload path')
        relative = path.relative_to(WORK)
        require('.git' not in relative.parts and 'runtime104' not in relative.parts and
                'execution104' not in relative.parts and 'replay104' not in relative.parts, 'excluded live path')
        name = 'payload' + (('/' + relative.as_posix()) if str(relative) != '.' else '')
        if name in members:
            return
        mode = path.lstat().st_mode
        require(stat.S_IMODE(mode) <= 0o777, 'special permission bits are not admitted')
        if stat.S_ISDIR(mode):
            members[name] = dict(kind='directory', mode=stat.S_IMODE(mode))
        else:
            require(stat.S_ISREG(mode), 'symlink or special payload entry')
            row = identity(path)
            members[name] = dict(kind='file', **{k: row[k] for k in ('bytes', 'sha256', 'mode')})
        if path != WORK:
            add(path.parent)

    def tree(path):
        add(path)
        require(stat.S_ISDIR(path.lstat().st_mode), 'tree root must be a directory')
        for child in sorted(path.iterdir()):
            mode = child.lstat().st_mode
            require(not stat.S_ISLNK(mode), 'symlink payload is not admitted')
            if stat.S_ISDIR(mode):
                tree(child)
            else:
                add(child)

    for relative in TREES:
        tree(WORK / relative)
    for path in sorted(files):
        add(path)
    return dict(sorted(members.items()))


class DigestReader:
    def __init__(self, stream):
        self.stream, self.total, self.digest = stream, 0, hashlib.sha256()

    def read(self, size):
        block = self.stream.read(size)
        self.total += len(block)
        self.digest.update(block)
        return block


class DigestWriter:
    def __init__(self, stream):
        self.stream, self.total, self.digest = stream, 0, hashlib.sha256()

    def write(self, block):
        self.total += len(block)
        self.digest.update(block)
        return self.stream.write(block)

    def flush(self):
        self.stream.flush()


def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, 'use python3 -I -S -B')
    require(os.environ.get('LC_ALL') == os.environ.get('LANG') == 'C', 'pin C locale')
    require(not os.path.lexists(OUTPUT), 'fresh delivery directory required')
    require(shutil.disk_usage(WORK).free > 5 * 1024 ** 3, 'at least 5 GiB free storage required')
    OUTPUT.mkdir(mode=0o700)
    DELIVERY.mkdir(parents=True, mode=0o700)
    report = dict(schema='heptakernel.runtime103-evidence-packaging.v1', status='RUNNING',
                  stage='admit-completed-reports', output=str(OUTPUT), started_unix_ns=time.time_ns(),
                  driver=identity(Path(__file__).resolve()), readback_utility=identity(READBACK),
                  environment=dict(LC_ALL='C', LANG='C'), original_absolute_root=str(WORK),
                  source_commit=FROZEN, active_campaign_job='1a2c66f7c2f-49c7-208a7',
                  new_compiler_invocations=0, new_native_calls=0, new_guest_executions=0,
                  original_semantic_verifiers_reexecuted=False, default_runtime_installed=False,
                  full_linux_acceptance='HOLD')

    def save(stage):
        report['stage'] = stage
        temporary = OUTPUT / 'report.json.tmp'
        temporary.write_bytes(encoded(report))
        temporary.replace(OUTPUT / 'report.json')
        print(json.dumps({'stage': stage, 'status': report['status']}, sort_keys=True), flush=True)

    save(report['stage'])
    try:
        report['git_before'] = git_snapshot()
        for relative, digest in EXPECTED.items():
            require(identity(WORK / relative)['sha256'] == digest, 'completed report changed: ' + relative)
        pipeline = load_module('runtime103_packaging_pipeline', ROOT / 'tools/qualify_hia_cold_memory_runtime_v1.py')
        qualified = pipeline.qualification(WORK / 'cold-memory-v1', {'target': 'paging'})
        put(DELIVERY / 'qualification.json', dict(
            schema='heptakernel.runtime103-completed-qualification-binding.v1',
            status='PASS', observed_qualification=qualified,
            original_complete_producer_guest_executions=24,
            original_independent_aggregate_new_guest_executions=0,
            new_compiler_invocations=0, new_native_calls=0, new_guest_executions=0,
            original_semantic_verifiers_reexecuted=False,
            internal_configuration_calls_directly_traced=False,
            default_runtime_installed=False, full_linux_acceptance='HOLD'))
        report['qualified_reports'] = {relative: identity(WORK / relative) for relative in EXPECTED}
        source_update = read(WORK / 'memory-source-update-v1/report.json')
        names = source_update['bound_source_names']
        require(len(names) == len(set(names)) == 605, 'future104 frozen source inventory')
        frozen_before = {name: identity(ROOT / name) for name in names}
        make_before = identity(ROOT / 'Makefile')

        sources, inventories = {}, {}
        files = {WORK / relative for relative in FIXED}

        def include(name, row, owner):
            relative = Path(name)
            require(not relative.is_absolute() and '..' not in relative.parts and '.git' not in relative.parts,
                    'unsafe repository source name')
            path = ROOT / relative
            actual = checked(path, row)
            if name in sources:
                require(sources[name]['identity'] == actual, 'source role identity collision')
            else:
                sources[name] = {'identity': actual, 'roles': []}
            if owner not in sources[name]['roles']:
                sources[name]['roles'].append(owner)
            files.add(path)

        source_reports = [WORK / relative / 'report.json' for relative in TREES]
        source_reports.append(WORK / 'production-baseline-r4/report.json')
        for path in source_reports:
            data = read(path)
            inputs = data.get('source_inputs', {})
            require(isinstance(inputs, dict), 'source inventory mapping required')
            owner = path.relative_to(WORK).as_posix()
            inventories[owner] = list(inputs)
            for name, row in inputs.items():
                include(name, row, owner)
        for name, row in pipeline.sources().items():
            include(name, row, 'pipeline-orchestration-source')
        toolchains = read(WORK / 'production-baseline/toolchains/report.json')
        for label in ('catalog', 'restorer'):
            row = toolchains[label]
            include(Path(row['path']).relative_to(ROOT).as_posix(), row, 'toolchain-' + label)
        catalog = read(toolchains['catalog']['path'])
        for name, row in catalog['validator_inputs'].items():
            include(name, row, 'toolchain-validator-input')
        for label, capsule in toolchains['capsules'].items():
            for kind in ('archive', 'manifest'):
                row = capsule[kind]
                include(Path(row['path']).relative_to(ROOT).as_posix(), row, 'toolchain-capsule-' + label + '-' + kind)
        qemu = read(WORK / 'qualified-qemu/report.json')
        for row in [qemu['capsule']['manifest'], *qemu['capsule']['parts']]:
            include(Path(row['path']).relative_to(ROOT).as_posix(), row, 'qualified-qemu-source-capsule')
        put(DELIVERY / 'source-closure.json', dict(
            schema='heptakernel.runtime103-evidence-source-closure.v1', source_commit=FROZEN,
            source_root=str(ROOT), inventories=inventories, files=sources,
            repository_source_files=len(sources), historical_nested_identities_flattened=False))
        report['source_files'] = len(sources)
        report['source_inventory_counts'] = {name: len(rows) for name, rows in inventories.items()}
        report['exact_tree_roots'] = list(TREES)
        report['exact_support_files'] = list(FIXED)
        report['frozen_native_sources_checked'] = len(frozen_before)
        save('scan-immutable-payload')
        members = scan_paths(files)
        manifest = dict(schema='heptakernel.runtime103-evidence-members.v1', original_absolute_root=str(WORK),
                        source_commit=FROZEN, files=sum(r['kind'] == 'file' for r in members.values()),
                        directories=sum(r['kind'] == 'directory' for r in members.values()),
                        payload_bytes=sum(r.get('bytes', 0) for r in members.values()), members=members)
        raw_manifest = encoded(manifest)
        with (DELIVERY / 'members.json.gz').open('xb') as raw:
            with gzip.GzipFile(fileobj=raw, filename='', mode='wb', compresslevel=6, mtime=0) as compressed:
                compressed.write(raw_manifest)
        report['payload_files'], report['payload_directories'] = manifest['files'], manifest['directories']
        report['payload_bytes'] = manifest['payload_bytes']
        report['member_manifest_raw_bytes'] = len(raw_manifest)
        save('compress-immutable-payload')
        archive_path = OUTPUT / 'payload.tar.gz'
        with archive_path.open('xb') as raw:
            with gzip.GzipFile(fileobj=raw, filename='', mode='wb', compresslevel=6, mtime=0) as compressed:
                writer = DigestWriter(compressed)
                with tarfile.open(fileobj=writer, mode='w|', format=tarfile.PAX_FORMAT) as archive:
                    for name, row in members.items():
                        info = tarfile.TarInfo(name)
                        info.mode, info.uid, info.gid, info.mtime = row['mode'], 0, 0, 0
                        info.uname = info.gname = ''
                        if row['kind'] == 'directory':
                            info.type, info.size = tarfile.DIRTYPE, 0
                            archive.addfile(info)
                        else:
                            path = WORK.joinpath(*Path(name).parts[1:])
                            info.type, info.size = tarfile.REGTYPE, row['bytes']
                            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
                                before = os.fstat(stream.fileno())
                                require(stat.S_ISREG(before.st_mode) and before.st_size == row['bytes'] and
                                        stat.S_IMODE(before.st_mode) == row['mode'], 'input changed before archive')
                                reader = DigestReader(stream)
                                archive.addfile(info, reader)
                                after = os.fstat(stream.fileno())
                                fields = ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_mtime_ns', 'st_ctime_ns')
                                require(all(getattr(before, key) == getattr(after, key) for key in fields) and reader.total == row['bytes'] and
                                        reader.digest.hexdigest() == row['sha256'], 'input changed while archiving')
                tar_identity = {'bytes': writer.total, 'sha256': writer.digest.hexdigest()}
        gzip_identity = identity(archive_path)
        report['tar'], report['gzip'] = tar_identity, gzip_identity
        save('split-compressed-archive')
        parts = []
        with archive_path.open('rb') as stream:
            while block := stream.read(PART_LIMIT):
                name = 'payload.tar.gz.part-' + str(len(parts)).zfill(3)
                with (DELIVERY / name).open('xb') as out:
                    out.write(block)
                parts.append(dict(name=name, bytes=len(block), sha256=hashlib.sha256(block).hexdigest()))
        member_identity = identity(DELIVERY / 'members.json.gz')
        index = dict(schema='heptakernel.runtime103-evidence-capsule.v1', status='BYTE_MODE_READBACK_PASS',
                     source_commit=FROZEN, original_absolute_root=str(WORK),
                     payload_files=manifest['files'], payload_directories=manifest['directories'],
                     payload_bytes=manifest['payload_bytes'], tar=tar_identity,
                     gzip={k: gzip_identity[k] for k in ('bytes', 'sha256')}, parts=parts,
                     maximum_part_bytes=PART_LIMIT,
                     member_manifest=dict(name='members.json.gz', **{k: member_identity[k] for k in ('bytes', 'sha256')},
                                          raw_bytes=len(raw_manifest), raw_sha256=hashlib.sha256(raw_manifest).hexdigest()),
                     permissions_preserved=True, ownership_and_mtimes_preserved=False,
                     absolute_report_paths_rewritten=False, contains_full_operating_system=False,
                     completed_runtime103_only=True, runtime104_included=False,
                     default_runtime_installed=False, full_linux_acceptance='HOLD')
        # Index is only considered published/admitted after this driver succeeds.
        put(DELIVERY / 'capsule.json', index)
        save('read-all-parts-and-members')
        verifier = load_module('runtime103_capsule_readback', READBACK)
        directory, loaded_index, loaded_manifest = verifier.load(DELIVERY)
        readback = verifier.walk_archive(directory, loaded_index, loaded_manifest)
        require(loaded_manifest == manifest, 'decoded member manifest changed')
        save('reread-all-original-payload-bytes')
        require(scan_paths(files) == members, 'original payload tree changed during packaging')
        require({name: identity(ROOT / name) for name in names} == frozen_before, 'frozen native sources changed')
        require(identity(ROOT / 'Makefile') == make_before, 'active root Makefile changed')
        require(pipeline.qualification(WORK / 'cold-memory-v1', {'target': 'paging'}) == qualified,
                'original completed qualification changed')
        report['git_after'] = git_snapshot()
        for source, name in ((Path(__file__).resolve(), 'pack_runtime103_v1.py'), (READBACK, 'capsule_readback.py')):
            with (DELIVERY / name).open('xb') as stream:
                stream.write(source.read_bytes())
        readback.update(status='BYTE_MODE_READBACK_PASS', original_tree_bytes_modes_names_unchanged=True,
                        frozen_native_source_files_unchanged=605, active_source_commit_unchanged=True,
                        active_root_makefile_unchanged=True, original_semantic_verifiers_reexecuted=False)
        put(DELIVERY / 'readback.json', readback)
        readme = '''# Complete runtime103 paging-configuration qualification capsule

This immutable batch preserves the original runtime103 builder, full 24-case
producer and original independent aggregate, their retained runtime101/102
ancestors, the 13-profile compiler restoration, the paging component and saved
component replay, the qualified QEMU runtime, and the exact source/capsule inputs.
The producer observed 24 actual guest boots; the independent aggregate observed
the same 24 saved cases and started zero new guests. The 22 successful paging
configuration observations are state observations. Internal configuration calls
were not directly traced. Full Linux acceptance remains HOLD; this batch neither
qualifies runtime104 nor installs a default runtime.

`qualification.json` binds the original completed report identities and exact
counts. `members.json.gz` records every archive member's name, size, SHA256 and
mode. `source-closure.json` records dedicated source inventories without merging
historical role-specific identities. `capsule.json` gives ordered bounded parts,
the complete compressed and uncompressed tar identities and exact totals.
`readback.json` records the complete byte/name/mode readback and unchanged-source
check. Packaging executed zero compilers, native subjects or guests and did not
rerun the original semantic qualification gates.

## Check the published parts

Run from this directory with a standard Python 3 supporting the standard-library
gzip/tarfile modules:

```sh
LC_ALL=C LANG=C /usr/bin/python3 -I -S -B capsule_readback.py --capsule "$PWD"
```

The utility admits all parts, hashes the concatenated gzip stream, validates all
tar member bytes/names/modes and the full uncompressed tar identity. It rejects
links, special entries, unsafe names, duplicates and missing/unexpected members.
No archive-controlled pathname is passed to generic tar extraction.

## Restore the captured files

Optional `--extract-to /absolute/absent/destination` performs the same complete
admission before creating a fresh destination, then writes only admitted regular
files and directories. The destination's parent must already exist and be
canonical. The utility never overwrites an existing destination. Archive member
`payload/` maps to that destination. It preserves bytes and POSIX modes, not file
ownership, timestamps or hard-link topology.

Original reports retain their exact absolute paths rooted at
`/home/qian-qi/heptakernel-0095-work`. Restoring to any other root permits byte
inspection only; the original semantic validators still require those original
paths. For their later replay, use a fresh isolated host/filesystem where that
absolute root is absent, restore there, and provide the original host tool
identities required by the retained reports. Never restore over the live campaign.
The capsule contains the qualified compiler/QEMU trees and their restoration
capsules, but is not a full operating-system image. System Python (including
sealed memfd support), GNU/e2fs tools and their required shared environment remain
external prerequisites recorded by the original evidence. No path rewriting,
replacement compiler, substituted guest case, or weakened verifier is implied.

The source snapshot is commit `450a7dafa9d8e6957291b7597082ba612afea89d`.
The changing outer cold-memory report, runtime104 outputs, active Git metadata,
and publisher Git metadata are deliberately absent. The full unpartitioned gzip
archive remains in task storage and is not a Git object; each published part is
at most 8,388,480 bytes. Publication status is established by a separate Git
receipt, not by this archive readback.
'''
        with (DELIVERY / 'README.md').open('x') as stream:
            stream.write(readme)
        publication = []
        for path in sorted(DELIVERY.iterdir()):
            row = identity(path)
            require(row['bytes'] <= PART_LIMIT, 'published object exceeds exact cap')
            publication.append(dict(repository_path=PUBLISH_REL + '/' + path.name,
                                    local_path=str(path), **{k: row[k] for k in ('bytes', 'sha256')}))
        report.update(status='BYTE_MODE_READBACK_PASS', finished_unix_ns=time.time_ns(),
                      readback=readback, parts=len(parts), part_bytes=sum(r['bytes'] for r in parts),
                      part_concatenation_identity_verified=True, all_original_trees_reread=True,
                      source_closure_unchanged=True, publication_files=publication,
                      publication_total_bytes=sum(r['bytes'] for r in publication),
                      maximum_publication_file_bytes=max(r['bytes'] for r in publication),
                      source_closure=identity(DELIVERY / 'source-closure.json'),
                      member_manifest=identity(DELIVERY / 'members.json.gz'),
                      capsule_index=identity(DELIVERY / 'capsule.json'), actual_git_push=False)
        save('complete')
        summary = {k: report[k] for k in (
            'schema', 'status', 'stage', 'output', 'source_commit', 'original_absolute_root',
            'payload_files', 'payload_directories', 'payload_bytes', 'tar', 'gzip', 'parts', 'part_bytes',
            'source_files', 'source_inventory_counts', 'exact_tree_roots', 'exact_support_files',
            'member_manifest', 'member_manifest_raw_bytes', 'source_closure', 'capsule_index',
            'readback', 'publication_files', 'publication_total_bytes', 'maximum_publication_file_bytes',
            'new_compiler_invocations', 'new_native_calls', 'new_guest_executions',
            'original_semantic_verifiers_reexecuted', 'default_runtime_installed', 'full_linux_acceptance',
            'actual_git_push', 'driver', 'readback_utility', 'started_unix_ns', 'finished_unix_ns')}
        put(OUTPUT / 'review-summary.json', summary)
        print(json.dumps({'status': report['status'], 'summary': str(OUTPUT / 'review-summary.json'),
                          'parts': len(parts), 'gzip_bytes': gzip_identity['bytes'],
                          'publication_bytes': report['publication_total_bytes']}, sort_keys=True), flush=True)
    except BaseException as error:
        report.update(status='FAIL', error_type=type(error).__name__, error=str(error), finished_unix_ns=time.time_ns())
        save(report['stage'])
        raise


if __name__ == '__main__':
    main()
