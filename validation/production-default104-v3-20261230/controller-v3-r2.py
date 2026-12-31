#!/usr/bin/env python3
"""New v3 default104 adoption controller; source preparation is not execution.

An explicit future run uses the retained original desktop paths, exact
published reports, a reviewed nine-file manifest and a fixed source parent.
No command publishes Git refs or requests guests. The existing runtime104
image is adopted once through its unchanged original verifier. Publication
may need a later read-only merge proof if remote main advances.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

WORK = Path('/home/qian-qi/heptakernel-0095-work')
ACTIVE = WORK / 'HeptaKernel'
FROZEN = '450a7dafa9d8e6957291b7597082ba612afea89d'
EVIDENCE = '66bda445c72f88aca316edae6619a82989ab9dec'
BUILD = WORK / 'cold-memory-v1/runtime104/report.json'
QUALIFICATION_SHA = '5dfc7cbaee005e80f94737192e09e095dd2f4e91a1b482a4fcf099502458eabe'
NATIVE_INVENTORY_SHA = 'fb2fa036cba5c4d15329130f3b218de843d12934d62f8c7dfb52383df7dbebba'
FROZEN_MAKE_SHA = 'eacf7b7a4c711b51c9534553c9d38e88ae73b9308b1e6633ad534bc2776d0521'
CONTROL = {
    'tools/qualify_hia_cold_memory_runtime_v1.py':
        (20956, '39f5ac601489a4def6a3723b5e82f26bf02a529e4b260e9ca7efeceb0e9c9a83'),
    'tools/runtime_build_processes.py':
        (2401, '7bcbad5aa9277645e925ead4916ad2223c152c6495d03a44d5d7a22b97f24ee6'),
    'tools/ensure_hia_production_boot_v2.py':
        (12597, '95a2781d2532704a80a1548310c24a6e1874cac422f81ca62c18bfd93d401640'),
    'tools/hia_production_boot_v2.mk':
        (3433, '86101f8e6e796757cd01214508bac2ffe8b70fc8aae7dd4fb925cb2960a69f4a'),
}
NINE = {
    'Makefile', 'README.md',
    '.github/workflows/hia-production-kernel-entry-v1.yml',
    '.github/workflows/hia-production-kernel-entry-v2.yml',
    'docs/build.md', 'docs/hia-cold-memory-runtime-pipeline-v1.md',
    'docs/production-kernel-entry-v1.md', 'docs/production-kernel-entry-v2.md',
    'tests/test_hia_production_boot_v2.py',
}
HOST_TOOLS = {
    "/opt/android-sdk/platform-tools/mke2fs": [
        1003912,
        "a1d1a328cfc5aff2d879a850935d917ea2014623ab1a634b4b9049419858c0b3",
        509
    ],
    "/usr/bin/python3.12": [
        8014048,
        "665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a",
        493
    ],
    "/usr/bin/x86_64-linux-gnu-as": [
        745768,
        "63b1b31a8ea86adbbbe209d1de827379be1b2706f32b4b0c23b738b4a531f983",
        493
    ],
    "/usr/bin/x86_64-linux-gnu-gcc-13": [
        1023032,
        "d32b775cee11c3940d0ae8ca0cac87a0ff7d0506792b036100172134e8c0337c",
        493
    ],
    "/usr/bin/x86_64-linux-gnu-ld.bfd": [
        1359128,
        "41e1b3cc98a1248d89ed85d25eb2b89cc198e6b84827d4ca0d11c08c57a90426",
        493
    ],
    "/usr/bin/x86_64-linux-gnu-nm": [
        44544,
        "ea5fc06fbd570afad1aed34eabd3b0013c2e17d63886037e5b164bb1e60105dc",
        493
    ],
    "/usr/bin/x86_64-linux-gnu-objcopy": [
        166536,
        "917f6a61a550e1d7743956b8096295595a3f5ed42f75b490171d2308b50dbebb",
        493
    ],
    "/usr/bin/x86_64-linux-gnu-objdump": [
        390848,
        "667a7e87b556cd4e1cff3a1cc96f5ded6c5ca83206bbf6c96132d5d49bf48223",
        493
    ],
    "/usr/sbin/debugfs": [
        231288,
        "1e83118cc9582afcad2711fbb7f40f56668adccb386d988cb6d9ad5c2d001049",
        493
    ],
    "/usr/sbin/e2fsck": [
        373080,
        "c69c6315f602d389821b3a1dab1308618616259400f2cf5d997243c4a83c284c",
        493
    ]
}
SIGNALS = []


def require(value, message):
    if not value:
        raise ValueError(message)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON key: '+str(key))
        result[key] = value
    return result


def read(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=unique_pairs)


def save(path, value):
    path = Path(path)
    pending = path.with_name(path.name+'.new')
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()
    with pending.open('wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    pending.replace(path)


def identity(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            'absolute canonical file required: '+str(path))
    metadata = path.lstat()
    require(stat.S_ISREG(metadata.st_mode), 'regular file required: '+str(path))
    raw = path.read_bytes()
    final = path.lstat()
    require((metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns,
             metadata.st_mode) ==
            (final.st_dev, final.st_ino, final.st_size, final.st_mtime_ns, final.st_mode),
            'file changed while reading: '+str(path))
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                mode=stat.S_IMODE(metadata.st_mode))


def bytes_match(actual, expected):
    return all(actual[key] == expected[key] for key in ('bytes', 'sha256'))


def git_blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()


def collect_receipts(value, rows):
    if isinstance(value, dict):
        if set(value) == {'path', 'bytes', 'sha256'}:
            require(value['path'] not in rows or rows[value['path']] == value,
                    'conflicting immutable receipt')
            rows[value['path']] = value
        else:
            for child in value.values():
                collect_receipts(child, rows)
    elif isinstance(value, list):
        for child in value:
            collect_receipts(child, rows)


def captured_signal(number, frame):
    SIGNALS.append(dict(number=number, monotonic_ns=time.monotonic_ns()))


def check_cancelled():
    require(not SIGNALS, 'controller interrupted: '+str(SIGNALS))


def terminal_without_reaping(process):
    return os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None


def parse_tree(raw):
    result = {}
    for item in raw.split(b'\0'):
        if not item:
            continue
        metadata, name = item.split(b'\t', 1)
        mode, kind, sha = metadata.decode('ascii').split()
        path = name.decode('utf-8')
        require(path not in result and kind == 'blob', 'invalid source tree entry')
        result[path] = dict(mode=mode, git_blob=sha)
    return result


def verify_make_inverse(base, candidate):
    include = b'include tools/hia_production_boot_v2.mk\n'
    old = b'all: production-kernel\n'
    new = b'all: production-kernel-v2\n'
    require(candidate.count(include) == candidate.count(new) == 1 and
            candidate.replace(include, b'', 1).replace(new, old, 1) == base,
            'complete Makefile differs beyond two selector changes')


def prepare_output(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path and
            path.is_relative_to(WORK) and not path.is_relative_to(ACTIVE),
            'fresh output must use an original-work path outside checkout')
    require(not os.path.lexists(path), 'retain prior output; use a fresh destination')
    path.mkdir(parents=True, mode=0o700)
    (path/'temporary').mkdir(mode=0o700)
    return path


def run_process(output, report, stage, argv, *, cwd, timeout, category):
    """Keep raw streams and a receipt for launch, cancellation and cleanup."""
    require(re.fullmatch('[a-z0-9][a-z0-9-]*', stage) is not None, 'unsafe stage')
    check_cancelled()
    out, err = output/(stage+'.stdout'), output/(stage+'.stderr')
    require(not os.path.lexists(out) and not os.path.lexists(err), 'stage output exists')
    row = dict(stage=stage, category=category, argv=list(argv), cwd=str(cwd),
        timeout_seconds=timeout, cleanup_grace_seconds=90, cleanup_reap_seconds=10,
        environment=dict(TMPDIR=str(output/'temporary'), LC_ALL='C', LANG='C'),
        status='STARTING', pid=None, exit=None, start_new_session=True,
        popen_attempted=False,
        terminal_observed=False, process_group_stopped=False, error=None,
        cleanup_errors=[], cleanup_events=[], stdout=None, stderr=None,
        timed_out=False, started_monotonic_ns=time.monotonic_ns(),
        signals_before=list(SIGNALS))
    report['processes'].append(row)
    save(output/'report.json', report)
    process = None
    failure = None
    try:
        with out.open('xb') as stdout, err.open('xb') as stderr:
            try:
                check_cancelled()
                if category == 'one-bare-make-adoption':
                    require(report['bare_make_attempts'] == 0, 'one Make attempt only')
                    report['bare_make_attempts'] += 1
                row['popen_attempted'] = True
                process = subprocess.Popen(argv, cwd=cwd,
                    env={**os.environ, **row['environment']}, stdout=stdout,
                    stderr=stderr, start_new_session=True)
                if category == 'one-bare-make-adoption':
                    report.update(adoption_status='RUNNING', new_guest_executions=None,
                        new_compiler_invocations=None, new_native_calls=None)
                row.update(status='RUNNING', pid=process.pid)
                save(output/'report.json', report)
                deadline = time.monotonic()+timeout
                while not terminal_without_reaping(process):
                    check_cancelled()
                    if time.monotonic() >= deadline:
                        raise subprocess.TimeoutExpired(argv, timeout)
                    time.sleep(0.05)
                row['terminal_observed'] = True
                check_cancelled()
            except BaseException as error:
                failure = error
            finally:
                if process is not None:
                    # Signal handlers record only; they cannot interrupt cleanup.
                    owned = False
                    try:
                        terminal_without_reaping(process)
                        owned = True
                    except BaseException as error:
                        row['cleanup_errors'].append(dict(stage='ownership', error=repr(error)))
                    if owned:
                        try:
                            os.killpg(process.pid, signal.SIGTERM)
                            row['cleanup_events'].append('SIGTERM_SENT')
                        except ProcessLookupError:
                            row['cleanup_events'].append('GROUP_ABSENT_AT_TERM')
                        except BaseException as error:
                            row['cleanup_errors'].append(dict(stage='term', error=repr(error)))
                        try:
                            deadline = time.monotonic()+90
                            while not terminal_without_reaping(process) and time.monotonic() < deadline:
                                time.sleep(0.05)
                        except BaseException as error:
                            row['cleanup_errors'].append(dict(stage='grace', error=repr(error)))
                        killed = False
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                            row['cleanup_events'].append('SIGKILL_SENT_BEFORE_REAP')
                            killed = True
                        except ProcessLookupError:
                            row['cleanup_events'].append('GROUP_ABSENT_AT_KILL')
                            killed = True
                        except BaseException as error:
                            row['cleanup_errors'].append(dict(stage='kill', error=repr(error)))
                        try:
                            process.wait(timeout=10)
                            row['terminal_observed'] = True
                            row['process_group_stopped'] = killed
                        except BaseException as error:
                            row['cleanup_errors'].append(dict(stage='reap', error=repr(error)))
    except BaseException as error:
        if failure is None:
            failure = error
    finally:
        if category == 'one-bare-make-adoption' and process is not None and \
                process.returncode is not None:
            report['bare_make_returns'] += 1
        row.update(exit=None if process is None else process.returncode,
            error=None if failure is None else repr(failure),
            timed_out=isinstance(failure, subprocess.TimeoutExpired),
            duration_monotonic_ns=time.monotonic_ns()-row['started_monotonic_ns'],
            signals_after=list(SIGNALS))
        for key, path in (('stdout', out), ('stderr', err)):
            if path.exists():
                try:
                    row[key] = identity(path)
                except BaseException as error:
                    row[key+'_capture_error'] = repr(error)
                    if failure is None:
                        failure = error
                        row['error'] = repr(error)
        passed = failure is None and not row['cleanup_errors'] and not SIGNALS and \
            process is not None and process.returncode == 0 and row['process_group_stopped']
        row['status'] = 'PASS' if passed else 'FAIL'
        save(output/'report.json', report)
    require(row['status'] == 'PASS', 'child failed: '+stage)
    return out.read_bytes()


def execute_reviewed(args, output, report):
    require(re.fullmatch('[0-9a-f]{40}', args.expected_main) is not None,
            'fixed expected main required')
    require(re.fullmatch('[0-9a-f]{64}', args.manifest_sha256) is not None,
            'fixed reviewed manifest digest required')
    require(os.environ.get('LANG') == os.environ.get('LC_ALL') == 'C', 'C locale required')
    require(all(not os.environ.get(key) for key in
        ('MAKEFLAGS', 'MFLAGS', 'MAKEFILES', 'GNUMAKEFLAGS', 'GIT_DIR', 'GIT_WORK_TREE',
         'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES')),
        'uncontrolled Make or Git path override')
    require(not os.path.lexists(args.entry_output), 'fresh adoption output required')
    require(args.entry_output.is_absolute() and args.entry_output.resolve() == args.entry_output
            and args.entry_output.is_relative_to(WORK)
            and not args.entry_output.is_relative_to(ACTIVE)
            and not args.entry_output.is_relative_to(output)
            and not output.is_relative_to(args.entry_output), 'separate original-work entry output required')
    for key in tuple(os.environ):
        if key.startswith('GIT_TRACE') or key == 'GIT_CURL_VERBOSE':
            os.environ.pop(key)
    os.environ['GIT_TERMINAL_PROMPT'] = '0'
    controller_python = Path(sys.executable).resolve(strict=True)
    make_python = Path('/usr/bin/python3').resolve(strict=True)
    controller_python_identity = identity(controller_python)
    require(controller_python == make_python == Path('/usr/bin/python3.12') and
            controller_python_identity['bytes'] == 8014048 and
            controller_python_identity['sha256'] ==
                '665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a',
            'controller and Make must use the exact original Python before any child')
    report['python_execution'] = dict(controller=controller_python_identity,
        make_argument='/usr/bin/python3', resolved_make=str(make_python),
        same_original_interpreter=True)
    controls_before = {name: identity(ACTIVE/name) for name in CONTROL}
    require(all((row['bytes'], row['sha256']) == CONTROL[name]
                for name, row in controls_before.items()), 'unchanged original controls required')
    manifest_identity = identity(args.manifest)
    require(manifest_identity['sha256'] == args.manifest_sha256, 'reviewed manifest changed')
    manifest = read(args.manifest)
    require(manifest['schema'] == 'heptakernel.default104-reviewed-candidate.v3'
            and manifest['expected_main'] == args.expected_main, 'reviewed v3 parent mismatch')
    require(re.fullmatch('[0-9a-f]{40}', manifest['expected_tree']) is not None,
            'fixed reviewed parent tree required')
    require(set(manifest['candidate_files']) == set(manifest['base_files']) == NINE,
            'exact nine source paths required')
    require(bytes_match(identity(Path(__file__).resolve()), manifest['controller']),
            'reviewed v3 controller differs')
    require(bytes_match(identity(args.patch), manifest['patch']), 'reviewed patch differs')
    require(identity(args.qualification)['sha256'] == QUALIFICATION_SHA,
            'published runtime104 qualification differs')
    inventory_identity = identity(args.native_inventory)
    require((inventory_identity['bytes'], inventory_identity['sha256']) ==
            (195729, NATIVE_INVENTORY_SHA), 'published 605-source mode inventory differs')
    residency_identity = identity(args.residency_receipt)
    source_readback_identity = identity(args.source_readback)
    require(type(manifest.get('residency_receipt')) is dict and
            bytes_match(residency_identity, manifest['residency_receipt']) and
            type(manifest.get('source_readback')) is dict and
            bytes_match(source_readback_identity, manifest['source_readback']),
            'reviewed original-resident readback receipts required')
    residency = read(args.residency_receipt)
    require(residency['schema'] ==
                'heptakernel.runtime104.original-desktop-readonly-resumption.v1' and
            residency['status'] == 'ORIGINAL_TOOL_AND_RECEIPT_BYTES_MATCH_READONLY' and
            residency['host'] == 'desktop' and residency['original_source_commit'] == FROZEN and
            all(residency['scope'][key] == 0 for key in
                ('runtime104_v3_controller_executions', 'original_preflight_executions',
                 'original_semantic_verifier_executions', 'new_compiler_invocations',
                 'new_native_calls', 'new_guest_boots', 'make_invocations',
                 'target_library_loads', 'host_process_enumerations',
                 'durable_job_enumerations', 'host_file_mutations', 'git_ref_mutations',
                 'global_tool_mode_changes')), 'retained original-desktop evidence differs')
    observed_tools = {row['path']: row for row in residency['external_tool_matches']}
    require(len(residency['external_tool_matches']) == len(observed_tools) == 10 and
            set(observed_tools) == set(HOST_TOOLS), 'exact original tool set required')
    tools_before = {}
    for name, (size, digest, mode) in HOST_TOOLS.items():
        prior = observed_tools[name]
        require(prior['expected'] == dict(bytes=size, sha256=digest) and
                prior['observed']['path'] == name and prior['observed']['size'] == size and
                prior['observed']['sha256'] == digest and prior['observed']['mode'] == mode and
                prior['original_expected_mode_claimed'] is False,
                'original tool byte pin or separately observed executable mode differs')
        current = identity(Path(name))
        require((current['bytes'], current['sha256'], current['mode']) ==
                (size, digest, mode) and os.access(name, os.X_OK),
                'retained original executable tool differs: '+name)
        tools_before[name] = current
    known_old_outputs = [
        str(WORK/'default104-entry-continuity-v1'),
        str(WORK/'production-default104-v2-r1')]
    require(residency['known_old_adoption_outputs'] ==
                [dict(path=name, result='PATH_NOT_FOUND') for name in known_old_outputs] and
            all(not os.path.lexists(name) for name in known_old_outputs),
            'a known old adoption output exists; do not start a duplicate')
    report.update(environment_admission='RETAINED_ORIGINAL_DESKTOP',
        archive_restoration_claimed=False, host_tool_inputs=tools_before)
    qualification = read(args.qualification)
    require(qualification['status'] == 'PASS' and
            qualification['original_pipeline_total_guest_boots'] == 48 and
            set(qualification['saved_pipeline_candidates']) == {'paging', 'memory'} and
            qualification['saved_pipeline_new_guest_executions'] == 0,
            'complete original campaign and saved pipeline required')
    receipts = {}
    collect_receipts(qualification, receipts)
    require(len(receipts) == 16, 'complete immutable qualification receipt set required')
    protected_before = {name: identity(Path(name)) for name in receipts}
    require(all(bytes_match(protected_before[name], row) for name, row in receipts.items()),
            'published original qualification receipt changed')
    protected_before.update({str(args.qualification): identity(args.qualification),
        str(args.native_inventory): inventory_identity,
        str(args.residency_receipt): residency_identity,
        str(args.source_readback): source_readback_identity,
        str(args.manifest): manifest_identity, str(args.patch): identity(args.patch),
        str(Path(__file__).resolve()): identity(Path(__file__).resolve())})
    protected_before.update(tools_before)
    build_native = read(BUILD)['source_inputs']
    retained = read(args.native_inventory)
    require(retained['status'] == 'SOURCE_IDENTITY_MATCH' and retained['source_commit'] == FROZEN
            and retained['compared_source_files'] == 605 and retained['differences'] == []
            and retained['qualification'] == qualification,
            'retained native inventory does not bind the published qualification')
    expected_native = retained['source_inputs']
    require(len(expected_native) == 605 and set(expected_native) == set(build_native)
            and not (set(expected_native) & NINE), 'native/candidate source boundary differs')
    require(all(bytes_match(row, build_native[name]) and row['path'] == str(ACTIVE/name)
                and set(row) == {'path', 'bytes', 'sha256', 'mode'} and row['mode'] == 0o600
                for name, row in expected_native.items()),
            'original 605 input paths, hashes and 0600 modes required')

    resident_sources = read(args.source_readback)
    require(resident_sources['schema'] ==
                'heptakernel.runtime104.original-desktop-605-source-readback.v1' and
            resident_sources['status'] == 'ALL_605_ORIGINAL_SOURCE_PATH_BYTES_SHA256_MODE_MATCH' and
            resident_sources['source_commit'] == FROZEN and
            resident_sources['qualified_commit'] == EVIDENCE and
            resident_sources['host'] == 'desktop' and
            resident_sources['source_inventory']['sha256'] == NATIVE_INVENTORY_SHA and
            resident_sources['actual_unique_files'] == 605 and
            resident_sources['actual_source_bytes'] == 11956417 and
            resident_sources['qualification_semantics_executed'] is False and
            resident_sources['default_adoption_executed'] is False and
            all(resident_sources[key] == 0 for key in
                ('native_calls', 'compiler_invocations', 'guest_boots',
                 'make_invocations', 'host_mutations')),
            'complete resident-source readback required')
    observations = resident_sources['inherited'] + resident_sources['fresh']
    observed_sources = {row['name']: row for row in observations}
    require(len(observations) == len(observed_sources) == 605 and
            set(observed_sources) == set(expected_native), 'resident source set differs')
    for name, row in observed_sources.items():
        expected = expected_native[name]
        observed = row['observed']
        require(row['identity_match'] is True and row['expected'] == expected and
                observed['path'] == expected['path'] and observed['size'] == expected['bytes'] and
                observed['sha256'] == expected['sha256'] and observed['mode'] == expected['mode'],
                'resident source observation differs: '+name)

    def native_snapshot():
        actual = {name: identity(ACTIVE/name) for name in expected_native}
        require(actual == expected_native, 'native path, bytes, hash or actual mode changed')
        return actual

    def protected_snapshot():
        actual = {name: identity(Path(name)) for name in protected_before}
        require(actual == protected_before, 'immutable qualification/controller input changed')
        return actual

    before = native_snapshot()
    original_make = identity(ACTIVE/'Makefile')
    require(original_make['sha256'] == FROZEN_MAKE_SHA, 'original frozen Makefile changed')
    report.update(manifest=manifest_identity, patch=identity(args.patch),
        original_receipts_before=protected_before, native_source_inputs=before,
        control_source_inputs=controls_before, residency_receipt=residency_identity,
        source_readback=source_readback_identity)
    save(output/'report.json', report)

    def git(stage, arguments, timeout=600):
        return run_process(output, report, stage,
            ['/usr/bin/git', '--no-optional-locks', '-c', 'credential.interactive=false',
             '-c', 'gc.auto=0', *arguments], cwd=ACTIVE, timeout=timeout, category='git')

    def observed_parent(stage):
        fields = git(stage, ['ls-remote', '--exit-code', 'origin', 'refs/heads/main']).decode('ascii').split()
        require(len(fields) == 2 and fields[1] == 'refs/heads/main' and
                re.fullmatch('[0-9a-f]{40}', fields[0]) is not None,
                'one exact remote main identity required')
        return fields[0]

    def same_parent(stage):
        require(observed_parent(stage) == args.expected_main, 'remote main advanced')

    require(git('original-head', ['rev-parse', 'HEAD']).decode('ascii').strip() == FROZEN,
            'original checkout already moved')
    require(git('original-tracked-status', ['status', '--porcelain=v1', '--untracked-files=no']) == b'',
            'original tracked checkout not clean')
    require(git('original-index-diff', ['diff', '--cached', '--name-only']) == b'',
            'original index not clean')
    index_before = git('index-before-parent-import', ['ls-files', '--stage', '-z'])
    same_parent('remote-before-parent-import')
    git('fetch-fixed-parent', ['fetch', '--no-tags', '--filter=blob:none',
        '--no-write-fetch-head', 'origin', args.expected_main], timeout=1800)
    require(git('fixed-parent-commit', ['rev-parse', '--verify', args.expected_main+'^{commit}'])
            .decode('ascii').strip() == args.expected_main, 'fixed parent import differs')
    parent_tree = git('fixed-parent-tree', ['rev-parse', '--verify', args.expected_main+'^{tree}'])
    require(parent_tree.decode('ascii').strip() == manifest['expected_tree'], 'parent tree differs')
    require(git('head-after-parent-import', ['rev-parse', 'HEAD']).decode('ascii').strip() == FROZEN
            and git('index-after-parent-import', ['ls-files', '--stage', '-z']) == index_before
            and git('status-after-parent-import', ['status', '--porcelain=v1', '--untracked-files=no']) == b'',
            'parent import changed original HEAD, index or tracked files')
    require(native_snapshot() == before and identity(ACTIVE/'Makefile') == original_make,
            'parent import changed frozen source')
    protected_snapshot()
    git('parent-retains-published104', ['merge-base', '--is-ancestor', EVIDENCE, args.expected_main])
    paths = sorted(expected_native)
    frozen_tree = parse_tree(git('frozen-source-tree', ['ls-tree', '-r', '-z', FROZEN, '--', *paths]))
    current_tree = parse_tree(git('parent-source-tree', ['ls-tree', '-r', '-z', args.expected_main, '--', *paths]))
    expected_tree = {name: dict(mode='100644', git_blob=git_blob((ACTIVE/name).read_bytes()))
                     for name in paths}
    require(frozen_tree == current_tree == expected_tree,
            'current parent changes a qualified native Git blob or executable mode')
    base_tree = parse_tree(git('parent-candidate-tree',
        ['ls-tree', '-r', '-z', args.expected_main, '--', *sorted(NINE)]))
    require(base_tree == {name: dict(mode='100644', git_blob=row['git_blob'])
                         for name, row in manifest['base_files'].items()},
            'reviewed nine parent Git identities differ')
    same_parent('remote-after-source-preflight')
    preflight = dict(schema='heptakernel.runtime104-current-parent-source-preflight.v3',
        status='SOURCE_IDENTITY_MATCH', source_commit=FROZEN,
        current_main=args.expected_main, current_main_tree=manifest['expected_tree'],
        compared_source_files=605, differences=[], source_inputs=before,
        frozen_git_entries=frozen_tree, parent_git_entries=current_tree,
        qualification=qualification, original_605_modes_preserved=True,
        missing_old_preflight_reconstructed=False,
        new_guest_executions=0, new_compiler_invocations=0, new_native_calls=0)
    save(output/'current-parent-preflight.json', preflight)
    report['current_parent_preflight'] = identity(output/'current-parent-preflight.json')
    if args.preflight_only:
        report.update(status='SOURCE_PREFLIGHT_PASS_NO_ADOPTION',
            new_guest_executions=0, new_compiler_invocations=0, new_native_calls=0)
        return

    check_cancelled()
    same_parent('remote-before-local-source-update')
    git('checkout-reviewed-parent', ['checkout', '--detach', args.expected_main], timeout=1800)
    require(git('updated-head', ['rev-parse', 'HEAD']).decode('ascii').strip() == args.expected_main,
            'checked-out parent differs')
    require(git('updated-parent-status', ['status', '--porcelain=v1', '--untracked-files=no']) == b'',
            'updated parent has unrelated tracked modifications')
    base = {name: (ACTIVE/name).read_bytes() for name in NINE}
    require(all(bytes_match(identity(ACTIVE/name), manifest['base_files'][name]) for name in NINE),
            'actual parent bytes differ from reviewed base')
    require(native_snapshot() == before, 'parent checkout changed a qualified source or mode')
    protected_snapshot()
    git('candidate-apply-check', ['apply', '--check', str(args.patch)])
    git('apply-reviewed-nine-files', ['apply', str(args.patch)])
    changed = git('candidate-changed-paths', ['diff', '--name-only']).decode().splitlines()
    require(len(changed) == 9 and set(changed) == NINE, 'unexpected candidate change')
    require(git('candidate-index-diff', ['diff', '--cached', '--name-only']) == b'', 'candidate was staged')
    require(all(bytes_match(identity(ACTIVE/name), manifest['candidate_files'][name])
                for name in NINE), 'candidate differs from reviewed bytes')
    candidate = {name: (ACTIVE/name).read_bytes() for name in NINE}
    verify_make_inverse(base['Makefile'], candidate['Makefile'])
    old, new = manifest['readme_frontier']['before'], manifest['readme_frontier']['after']
    require(type(old) is str and type(new) is str and old != new and old and new,
            'reviewed README frontier required')
    old_readme, new_readme = base['README.md'].decode(), candidate['README.md'].decode()
    require(old_readme.count(old) == new_readme.count(new) == 1
            and new_readme.replace(new, old, 1) == old_readme,
            'README changed outside the reviewed frontier')
    require(native_snapshot() == before, 'patch changed a qualified source or mode')
    require({name: identity(ACTIVE/name) for name in CONTROL} == controls_before,
            'original orchestration control changed')
    protected_snapshot()
    make_argv = ['/usr/bin/make', '--no-print-directory',
        'HIA_PRODUCTION_V2_PYTHON=/usr/bin/python3',
        'HIA_PRODUCTION_V2_OUTPUT='+str(args.entry_output),
        'HIA_PRODUCTION_V2_TOOLCHAIN_REPORT=',
        'HIA_PRODUCTION_V2_ADOPT_BUILD_REPORT='+str(BUILD)]
    require(Path('/usr/bin/python3').resolve(strict=True) == controller_python and
            identity(controller_python) == controller_python_identity,
            'Make Python route changed before adoption')
    report.update(current_candidate={name: identity(ACTIVE/name) for name in sorted(NINE)},
        fresh_bare_make_argv=make_argv, adoption_status='NOT_YET_STARTED')
    save(output/'report.json', report)
    run_process(output, report, 'fresh-default104-bare-make-adoption', make_argv,
                cwd=ACTIVE, timeout=9000, category='one-bare-make-adoption')
    check_cancelled()
    # Definitions and the original file-only entry checker; never call verify().
    sys.path.insert(0, str(ACTIVE/'tools'))
    import ensure_hia_production_boot_v2 as entry
    require(entry.ROOT == ACTIVE and entry.pipeline.ROOT == ACTIVE
            and entry.pipeline.DEEP_VERIFICATION_TIMEOUT == 7200,
            'original root or recursive verifier deadline changed')
    adopted = entry.check_report(args.entry_output/'report.json')
    qualified = qualification['original_candidates']['memory']
    require(adopted['mode'] == 'adopted' and adopted['native_objects'] == 104
            and adopted['composition_report'] == qualified['build_report']
            and adopted['kernel'] == qualified['kernel'], 'exact original image continuity failed')
    require(adopted['new_guest_executions'] == 0 and len(adopted['commands']) == 1,
            'unexpected adoption execution scope')
    command = adopted['commands'][0]
    require(command['stage'] == 'verify-runtime104' and command['timeout_seconds'] == 7200
            and command['argv'] == [str(entry.pipeline.PYTHON), '-I', '-S', '-B',
                str(ACTIVE/entry.BUILDER), '--verify-only', str(BUILD)],
            'original recursive verifier invocation differs')
    require(native_snapshot() == before, 'adoption changed qualified native inputs')
    protected_snapshot()
    require({name: (ACTIVE/name).read_bytes() for name in NINE} == candidate,
            'candidate changed while adoption ran')
    require({name: identity(ACTIVE/name) for name in CONTROL} == controls_before,
            'original controls changed while adoption ran')
    require(git('final-head', ['rev-parse', 'HEAD']).decode('ascii').strip() == args.expected_main,
            'source parent changed during adoption')
    final_changes = git('final-changed-paths', ['diff', '--name-only']).decode().splitlines()
    require(len(final_changes) == 9 and set(final_changes) == NINE
            and git('final-index-diff', ['diff', '--cached', '--name-only']) == b'',
            'unexpected final tracked or staged changes')
    protected_snapshot()
    native_snapshot()
    require(Path('/usr/bin/python3').resolve(strict=True) == controller_python and
            identity(controller_python) == controller_python_identity,
            'original Python route changed during adoption')
    require(report['bare_make_attempts'] == report['bare_make_returns'] == 1,
            'exactly one attempted and returned Make process required')
    report.update(status='CURRENT_ENTRY_CONTINUITY_PASS', adoption_status='PASS',
        adoption_completed_monotonic_ns=time.monotonic_ns(),
        entry_report=identity(args.entry_output/'report.json'),
        entry_source_inputs=adopted['source_inputs'], kernel=adopted['kernel'], native_objects=104,
        original_605_native_inputs_unchanged=True, original_605_native_modes_unchanged=True,
        completed_campaign_receipts_unchanged=True, current_source_parent=args.expected_main,
        default_working_tree_selects_runtime104=True,
        new_guest_executions=0, new_compiler_invocations=0, new_native_calls=0,
        publication_status='REMOTE_READBACK_PENDING')
    save(output/'adoption-result.json', report)
    report['adoption_result'] = identity(output/'adoption-result.json')
    save(output/'report.json', report)
    try:
        remote_after = observed_parent('remote-after-adoption')
    except BaseException as error:
        last = report['processes'][-1]
        if SIGNALS or (last['pid'] is not None and not last['process_group_stopped']):
            raise
        report.update(publication_status='REMOTE_READBACK_PENDING',
            publication_readback_error=dict(type=type(error).__name__, message=repr(error)),
            publication_requires_fresh_read_only_proof=True)
    else:
        same = remote_after == args.expected_main
        report.update(remote_main_after_adoption=remote_after,
            publication_status='PARENT_LEASE_RETAINED' if same else 'REBASE_PROOF_REQUIRED',
            publication_requires_fresh_read_only_proof=not same)
    protected_snapshot()
    native_snapshot()
    require(identity(output/'adoption-result.json') == report['adoption_result'],
            'first completed adoption result changed')


def seal_terminal(output, report):
    """Seal cancellation after all children stop, then persist one final state.

    SIGINT/TERM are blocked before the cutoff and their pending set is sampled
    afterwards. Recorded or pending cancellation makes the terminal state FAIL.
    After this explicit terminal boundary there is no active child; late signals
    are ignored only while the immutable report, summary and completion receipt
    are written and this one-shot controller exits.
    """
    numbers = (signal.SIGINT, signal.SIGTERM)
    previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, numbers)
    cutoff = time.monotonic_ns()
    pending = sorted(int(number) for number in signal.sigpending() if number in numbers)
    cancellations = list(SIGNALS)
    cancellations.extend(dict(number=number, pending_at_terminal_cutoff=True)
                         for number in pending)
    report['terminal_seal'] = dict(cutoff_monotonic_ns=cutoff,
        blocked_signals=[int(number) for number in numbers],
        pending_signals=pending, recorded_signals=list(SIGNALS),
        later_signals='ignored_after_terminal_cutoff_until_controller_exit',
        no_active_children=all(row['pid'] is None or
            (row['exit'] is not None and row['process_group_stopped'])
            for row in report['processes']))
    if cancellations:
        report.update(status='FAIL', cancellation=cancellations)
    if not report['terminal_seal']['no_active_children']:
        report.update(status='FAIL', terminal_cleanup_incomplete=True)
    report['finished_unix_ns'] = time.time_ns()
    terminal = json.loads(json.dumps(report, sort_keys=True, allow_nan=False),
                          object_pairs_hook=unique_pairs)
    for number in numbers:
        signal.signal(number, signal.SIG_IGN)
    signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
    save(output/'report.json', terminal)
    summary = {key: value for key, value in terminal.items()
               if key not in ('processes', 'native_source_inputs')}
    save(output/'summary.json', summary)
    save(output/'terminal.json', dict(
        schema='heptakernel.default104-v3.terminal-seal.v1',
        status=terminal['status'], terminal_seal=terminal['terminal_seal'],
        report=identity(output/'report.json'), summary=identity(output/'summary.json')))
    return terminal


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expected-main', required=True)
    parser.add_argument('--manifest-sha256', required=True)
    for name in ('manifest', 'patch', 'qualification', 'native-inventory',
                 'residency-receipt', 'source-readback', 'output', 'entry-output'):
        parser.add_argument('--'+name, type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--preflight-only', action='store_true')
    mode.add_argument('--adopt-reviewed-candidate', action='store_true')
    args = parser.parse_args()
    require(__debug__ and not sys.flags.optimize and sys.flags.isolated
            and sys.flags.no_site and sys.dont_write_bytecode,
            'use python3 -I -S -B without optimization')
    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
            'child leaders must remain available for non-reaping cleanup')
    output = prepare_output(args.output)
    report = dict(schema='heptakernel.default104-current-entry-continuity.v3',
        status='RUNNING', output=str(output), expected_main=args.expected_main,
        source_commit_before=FROZEN, published_runtime104_commit=EVIDENCE,
        driver=identity(Path(__file__).resolve()), processes=[],
        started_unix_ns=time.time_ns(), bare_make_attempts=0, bare_make_returns=0,
        requested_guest_executions=0, new_guest_executions=0,
        new_compiler_invocations=0, new_native_calls=0,
        original_guest_boots_repeated=0, actual_git_push=False,
        default_switch_published=False, full_linux_acceptance='HOLD',
        historical_missing_preflight_reconstructed=False,
        original_candidate_bytes_claimed=False,
        adoption_status='NOT_ATTEMPTED', publication_status='NOT_REQUESTED',
        selected_mode='preflight-only' if args.preflight_only else 'reviewed-adoption')
    save(output/'report.json', report)
    handlers = {n: signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM)}
    failure = None
    try:
        for number in handlers:
            signal.signal(number, captured_signal)
        execute_reviewed(args, output, report)
        check_cancelled()
    except BaseException as error:
        failure = error
        report.update(status='FAIL', error_type=type(error).__name__, error=repr(error))
    finally:
        report = seal_terminal(output, report)
    print(json.dumps(dict(status=report['status'], summary=str(output/'summary.json'),
        bare_make_attempts=report['bare_make_attempts'], actual_git_push=False), sort_keys=True))
    if failure is not None:
        raise failure
    require(report['status'] != 'FAIL', 'interrupted controller')


if __name__ == '__main__':
    main()
