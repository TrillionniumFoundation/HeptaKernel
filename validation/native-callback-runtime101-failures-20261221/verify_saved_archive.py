#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read retained failure evidence without extracting or executing its artifacts.

Every content-addressed object is streamed through SHA256. Source snapshots are
then compared with their original Git commits using read-only git cat-file.
This verifies the retained evidence, not a successful runtime or guest run.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import struct
import subprocess
import tarfile

HERE = Path(__file__).resolve().parent
ARCHIVE_SHA256 = 'b5e78be5fea2c8a710c3cc82d0464d58905d669f399521700eebb2631ae37345'
MANIFEST_SHA256 = '4cf669ae723f15335dab149348e47159bcb12dac7fd890db60829df53d3e41fc'
ARCHIVE_BYTES, MANIFEST_BYTES = 4528516, 29634878
EXPECTED_COUNTS = dict(file_count=44079, symlink_count=0, unique_blobs=1148,
                       logical_bytes=2445791954, unique_bytes=1549939804)
REVISIONS = {
    'r3': ('97c0558414d57433aefe013f9038fe300d5d0c72',
           'b2d4ac61a7cb2f68b17ea63192df0c2b056c6b6d', '20261221T072145Z-5d782be772b3', 547),
    'r4': ('d863f99caecd654f55da3a8747e1b3fb5ca6f0c9',
           '4698208df3da6534deff4f7bf8ad047253d72f4e', '20261221T074431Z-41eb054a9dcc', 548),
}
ERRORS = {
    'r3': "ProofError('dispatch completion chain differs from its original provider call')",
    'r4': "OSError(122, 'Disk quota exceeded')",
}
TRACES = {
    'r3': ('663604f816a1d48fd29e9f6a7cf63e8edaa9ec75a3a63cd415b9f243e7060662', 2045),
    'r4': ('5dceafc7e1c916e1b3ad0218078bee0cf6acef742ddd4684783348da175cd884', 6224),
}
COMPILER_PROFILES = ['core', 'kernel', 'views', 'subviews', 'disjoint', 'capture',
                     'user-frame', 'irq', 'vm-views', 'user-views', 'anoncall', 'bootcall', 'timercall']
FORBIDDEN_JSON_KEYS = frozenset(('nodename', 'domainname', 'ssh_target'))
PREFLIGHT = 'r5/original-failure-point-readback/report.json'
LIBRARY_SHA256 = '0fe174360ba1d5e925391f89f2318ec7bfcb4677fd29e93abb215feddb20c2c7'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def file_identity(path):
    count, digest = 0, hashlib.sha256()
    with Path(path).open('rb') as stream:
        while chunk := stream.read(1024 * 1024):
            count += len(chunk)
            digest.update(chunk)
    return dict(bytes=count, sha256=digest.hexdigest())


def logical_path(name):
    path = PurePosixPath(name)
    require(isinstance(name, str) and bool(name) and not path.is_absolute()
            and '..' not in path.parts and name == path.as_posix()
            and '\x00' not in name and '\n' not in name, 'invalid logical path')
    return name


def build_prefix(version):
    return version + '/failed-build-cache/revisions/' + REVISIONS[version][2] + '/build/'


def private_json_check(value):
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            require(not FORBIDDEN_JSON_KEYS.intersection(item),
                    'generated JSON contains excluded identity field names')
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)


def inventory(manifest):
    require(manifest['schema'] == 'heptakernel.a94-content-addressed-evidence.v1', 'manifest schema')
    for name, value in EXPECTED_COUNTS.items():
        require(manifest[name] == value, 'manifest count: ' + name)
    for name in ('qualification_credit', 'archive_validation_executes_guests',
                 'archive_validation_executes_native_code'):
        require(manifest[name] is False, 'archive grants execution credit')
    require(manifest['raw_selected_file_bytes_preserved'] is True and
            manifest['symlink_records_are_not_followed'] is True, 'raw custody policy')
    by_name, blobs, json_blobs = {}, {}, set()
    for row in manifest['files']:
        name = logical_path(row['path'])
        require(name not in by_name and row['kind'] == 'file', 'duplicate or non-file inventory row')
        require(row['role'] == 'generated' and type(row['executable']) is bool, 'inventory role/mode')
        require(type(row['bytes']) is int and row['bytes'] >= 0, 'inventory byte count')
        digest = row['sha256']
        require(re.fullmatch('[0-9a-f]{64}', digest) is not None, 'inventory digest')
        require(digest not in blobs or blobs[digest] == row['bytes'], 'conflicting blob size')
        by_name[name], blobs[digest] = row, row['bytes']
        if name.endswith('.json'):
            json_blobs.add(digest)
    require(len(by_name) == EXPECTED_COUNTS['file_count'], 'logical file inventory')
    require(len(blobs) == EXPECTED_COUNTS['unique_blobs'], 'unique blob inventory')
    require(sum(row['bytes'] for row in by_name.values()) == EXPECTED_COUNTS['logical_bytes'],
            'logical byte total')
    require(sum(blobs.values()) == EXPECTED_COUNTS['unique_bytes'], 'unique byte total')
    require([row['label'] for row in manifest['selected_receipts']] ==
            ['r3/execution/result.json', 'r4/execution/result.json', PREFLIGHT], 'selected receipts')
    for receipt in manifest['selected_receipts']:
        row = by_name[receipt['label']]
        require(all(row[name] == receipt[name] for name in ('bytes', 'sha256')), 'selected receipt identity')
    return by_name, blobs, json_blobs


def slim_runtime(value):
    result = {name: value[name] for name in ('schema', 'status', 'output', 'error',
                                             'runtime_qualified', 'source_inputs', 'tools')}
    if 'native' in value:
        result['native_linked_object_count'] = value['native_linked_object_count']
        result['compiler_identities'] = value['native']['compiler_identities']
        # Some original owners retain compiler custody in their nested report
        # instead of copying it into the later aggregate's top-level table.
        # Preserve actual executable receipts, then bind all 13 launch options.
        compilers, pending = {}, [value['native']]
        while pending:
            item = pending.pop()
            if isinstance(item, dict):
                if {'path', 'bytes', 'sha256'} <= set(item) and isinstance(item['path'], str) and \
                        PurePosixPath(item['path']).name in ('native-compiler', 'compiler-rebuilt-2'):
                    row = {key: item[key] for key in ('path', 'bytes', 'sha256')}
                    require(row['path'] not in compilers or compilers[row['path']] == row,
                            'conflicting retained compiler identity')
                    compilers[row['path']] = row
                pending.extend(item.values())
            elif isinstance(item, list):
                pending.extend(item)
        result['compiler_receipts'] = compilers
        for name in ('syscall_exit_stack_proof', 'callback_finish_stack_proof'):
            result[name] = value[name]
    return result


def read_archive(path, sidecar):
    require(not path.is_symlink() and path.is_file(), 'archive must be a regular local file')
    archive_id = file_identity(path)
    require(archive_id == dict(bytes=ARCHIVE_BYTES, sha256=ARCHIVE_SHA256), 'archive identity')
    require(sidecar['archive'] == dict(name='evidence.tar.xz', **archive_id), 'archive sidecar identity')
    require(sidecar['schema'] == 'heptakernel.a94-content-addressed-evidence.v1' and
            sidecar['status'] == 'ARCHIVE_READBACK_PASS' and sidecar['parts'] == [], 'archive sidecar schema/status')
    require(sidecar['manifest_sha256'] == MANIFEST_SHA256 and sidecar['all_archived_blobs_reread'] is True,
            'archive sidecar readback')
    require(sidecar['qualification_credit'] is False and
            sidecar['new_guest_executions'] == sidecar['new_native_executions'] == 0, 'sidecar execution credit')
    wanted_names = {PREFLIGHT, 'r4/prior-image-diagnostic/result.json',
                    'r4/prior-image-diagnostic/exit-proof.json', 'r4/prior-image-diagnostic/normal-proof.json'}
    for version in REVISIONS:
        wanted_names.update((version + '/execution/result.json', version + '/execution/launch.json',
                             build_prefix(version) + 'report.json',
                             build_prefix(version)[:-6] + 'build.stderr'))
    wanted_names.update('r4/dependency-stopped-gates/' + name + '/result.json'
                        for name in ('bindings', 'stacks', 'guest_core', 'guest_consumers'))
    retained, seen, private_checks = {}, set(), 0
    manifest = by_name = blobs = json_blobs = wanted = None
    with tarfile.open(path, 'r|xz') as archive:
        for index, member in enumerate(archive):
            require(member.isfile() and not member.issym() and not member.islnk(),
                    'archive has a non-regular member; nothing is extracted')
            stream = archive.extractfile(member)
            require(stream is not None, 'missing regular-member stream')
            if index == 0:
                require(member.name == 'MANIFEST.json' and member.size == MANIFEST_BYTES, 'first manifest member')
                raw = stream.read()
                require(len(raw) == MANIFEST_BYTES and sha(raw) == MANIFEST_SHA256, 'embedded manifest identity')
                manifest = json.loads(raw)
                require(encoded(manifest) == raw, 'manifest canonical encoding')
                by_name, blobs, json_blobs = inventory(manifest)
                require(wanted_names <= set(by_name), 'required evidence missing from manifest')
                wanted = {}
                for name in wanted_names:
                    wanted.setdefault(by_name[name]['sha256'], []).append(name)
                continue
            require(manifest is not None and member.name.startswith('objects/'), 'unexpected archive member')
            digest = member.name.removeprefix('objects/')
            require(member.name == 'objects/' + digest and digest in blobs and digest not in seen
                    and member.size == blobs[digest], 'unknown, repeated or incorrectly sized blob')
            retain = digest in json_blobs or digest in wanted or digest == LIBRARY_SHA256
            chunks, count, calculated = [], 0, hashlib.sha256()
            while chunk := stream.read(1024 * 1024):
                count += len(chunk)
                calculated.update(chunk)
                if retain:
                    chunks.append(chunk)
            require(count == blobs[digest] and calculated.hexdigest() == digest, 'blob full readback failed')
            seen.add(digest)
            if retain:
                raw = b''.join(chunks)
                value = json.loads(raw) if digest in json_blobs else raw
                if digest in json_blobs:
                    private_json_check(value)
                    private_checks += 1
                for name in wanted.get(digest, []):
                    retained[name] = slim_runtime(value) if name.endswith('/build/report.json') else value
                if digest == LIBRARY_SHA256:
                    retained['preflight_library_bytes'] = raw
    require(manifest is not None and seen == set(blobs), 'archive missing content-addressed objects')
    require(private_checks == len(json_blobs), 'generated JSON inspection incomplete')
    require(file_identity(path) == archive_id, 'archive changed during verification')
    require(sidecar['file_count'] == len(by_name) and sidecar['unique_blobs'] == len(blobs), 'sidecar counts')
    return manifest, by_name, retained, private_checks


def git_sources(repository, commit, expected_tree, rows):
    tree = subprocess.run(['git', '-C', str(repository), 'rev-parse', commit + '^{tree}'],
                          check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()
    require(tree == expected_tree, 'original Git tree identity')
    names = sorted(rows)
    requested = ''.join(commit + ':' + logical_path(name) + '\n' for name in names).encode()
    result = subprocess.run(['git', '-C', str(repository), 'cat-file', '--batch'], input=requested,
                            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stream = io.BytesIO(result.stdout)
    for name in names:
        header = stream.readline().decode().rstrip('\n').split(' ')
        require(len(header) == 3 and header[1] == 'blob', 'original Git source missing: ' + name)
        size = int(header[2])
        raw = stream.read(size)
        require(stream.read(1) == b'\n' and len(raw) == size, 'truncated Git blob')
        require((size, sha(raw)) == (rows[name]['bytes'], rows[name]['sha256']), 'source differs from Git: ' + name)
    require(stream.read() == b'', 'extra Git batch bytes')
    projection = {name: {key: rows[name][key] for key in ('bytes', 'sha256')} for name in names}
    return dict(commit=commit, tree=tree, sources=len(names), all_snapshots_match_git=True,
                source_map_sha256=sha(encoded(projection)))


def source_binding(version, report, by_name, repository):
    commit, tree, _, count = REVISIONS[version]
    prefix = build_prefix(version) + 'inputs/'
    frozen = {name.removeprefix(prefix): row for name, row in by_name.items() if name.startswith(prefix)}
    require(set(frozen) == set(report['source_inputs']) and len(frozen) == count, 'exact source snapshot set')
    roots = set()
    for name, row in report['source_inputs'].items():
        logical_path(name)
        require(all(row[key] == frozen[name][key] for key in ('bytes', 'sha256')), 'source receipt/snapshot mismatch')
        require(row['path'].endswith('/' + name), 'source receipt path does not name snapshot')
        roots.add(row['path'][:-len(name)-1])
    require(len(roots) == 1, 'source snapshots have mixed original roots')
    return git_sources(repository, commit, tree, frozen)


def artifact_receipt(receipt, version, runtime, by_name):
    relative = PurePosixPath(receipt['path']).relative_to(PurePosixPath(runtime['output']))
    row = by_name[build_prefix(version) + logical_path(relative.as_posix())]
    require(all(row[key] == receipt[key] for key in ('bytes', 'sha256')), 'referenced retained artifact changed')


def stack_arithmetic(proof):
    require(proof['status'] == 'PASS', 'retained stack proof status')
    path = proof['dispatch_provider_call_path']
    require(len(path) == 2, 'retained wrapper path')
    first, last = path
    require(first['caller_debt'] == 136 and last['caller_debt'] == 968, 'retained wrapper/body debts')
    require(first['target'] == last['function'], 'retained wrapper path continuity')
    call = proof['dispatch_provider_call']
    require(all(last[key] == value for key, value in call.items()), 'retained provider edge')
    provider = call['bound'] - call['caller_debt'] - 8
    debt = first['caller_debt'] + 8 + last['caller_debt']
    require(provider == 2232 and call['bound'] == 3208 and debt == 1112, 'retained provider frame accounting')
    bound = debt + 8 + provider
    require(bound == proof['dispatch_provider_call_entry_bound'] == proof['dispatch_transitive_bound_bytes'] == 3352,
            'retained transitive wrapper accounting')
    require(proof['dispatch_provider_call_entry_debt'] == debt and proof['dispatch_peak_stack_bytes'] == 224 + 8 + bound == 3584,
            'retained callback peak')
    require(max(proof['component_bounds'].values()) == proof['maximum_stack_bytes'] == 55984,
            'retained complete callback maximum')
    require(proof['required_stack_bytes'] == 3 * 55984 + 4096 == 172048
            and proof['configured_stack_bytes'] == 262144, 'retained stack policy')
    return dict(wrapper_prefix_bytes=144, provider_local_bound_bytes=3208,
                dispatch_transitive_bound_bytes=3352, dispatch_peak_stack_bytes=3584,
                maximum_stack_bytes=55984, required_stack_bytes=172048, configured_stack_bytes=262144,
                new_decoder_or_native_executions=0, qualification_credit=False)


def elf_text(raw):
    require(raw[:6] == b'\x7fELF\x02\x01', 'preflight library must be little-endian ELF64')
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    require(header[1:4] == (3, 62, 1) and header[11] == 64, 'preflight library header')
    offset, count, names_index = header[6], header[12], header[13]
    require(count > 0 and names_index < count and offset + 64 * count <= len(raw), 'preflight section table')
    sections = [struct.unpack_from('<IIQQQQIIQQ', raw, offset + 64 * index) for index in range(count)]
    names = sections[names_index]
    strings = raw[names[4]:names[4]+names[5]]
    selected = []
    for row in sections:
        end = strings.find(b'\0', row[0])
        require(0 <= row[0] < len(strings) and end >= 0, 'preflight section name')
        if strings[row[0]:end] == b'.text':
            require(row[4] + row[5] <= len(raw), 'preflight text outside library')
            selected.append(raw[row[4]:row[4]+row[5]])
    require(len(selected) == 1, 'preflight text section is not unique')
    return selected[0]


def verify_failures(manifest, by_name, retained, repository):
    sources, failures = {}, {}
    for version, (commit, tree, _, _) in REVISIONS.items():
        execution = retained[version + '/execution/result.json']
        launch = retained[version + '/execution/launch.json']
        require(execution['status'] == 'BUILD_FAIL' and execution['returncode'] == 1
                and execution['guest_executions'] == 0, 'retained build execution is not a failure')
        require(execution['head'] == execution['head_after'] == launch['head'] == commit
                and execution['tree'] == launch['tree'] == tree and execution['worktree_clean_after'] is True,
                'retained build source commit')
        require(launch['status'] == 'RUNNING' and launch['guest_executions'] == 0
                and execution['command'] == launch['command'], 'retained launch/execution mismatch')
        report = retained[build_prefix(version) + 'report.json']
        require(report['schema'] == 'heptakernel.disk-init-runtime-build.v1' and
                report['status'] == 'FAIL' and report['runtime_qualified'] is False
                and report['error'] == ERRORS[version], 'retained original runtime failure')
        trace_name = build_prefix(version)[:-6] + 'build.stderr'
        trace = retained[trace_name]
        require(isinstance(trace, bytes) and (sha(trace), len(trace)) == TRACES[version], 'original first trace identity')
        if version == 'r3':
            require(b'dispatch completion chain differs from its original provider call' in trace
                    and b'analyze_dispatch' in trace, 'r3 first exception')
        else:
            require(all(word in trace for word in (b'Disk quota exceeded', b'Errno 122', b'path.write_bytes(raw)',
                                                   b'check_disk_init_boot_stack.py', b'disk_init_exec_start_build_support.py')),
                    'r4 quota exception chain')
        sources[version] = source_binding(version, report, by_name, repository)
        failures[version] = dict(status=execution['status'], runtime_status=report['status'], error=report['error'],
                                 trace=dict(logical_path=trace_name, bytes=len(trace), sha256=sha(trace)), guest_executions=0)
    groups = {}
    for name in ('bindings', 'stacks', 'guest_core', 'guest_consumers'):
        row = retained['r4/dependency-stopped-gates/' + name + '/result.json']
        require(row['schema'] == 'heptakernel.a94-runtime101-gate-execution.v1' and row['group'] == name
                and row['head'] == REVISIONS['r4'][0] and row['status'] == 'FAIL'
                and row['results'] == [] and 'dependency failed' in row['error'], 'dependent gate acquired credit')
        groups[name] = dict(status='FAIL', retained_results=0, completed_gate_executions=0)
    r4 = retained[build_prefix('r4') + 'report.json']
    require(r4['native_linked_object_count'] == 101, 'r4 native inventory')
    arithmetic = {}
    for name in ('syscall_exit_stack_proof', 'callback_finish_stack_proof'):
        arithmetic[name] = stack_arithmetic(r4[name])
    for name in ('exit-proof', 'normal-proof'):
        arithmetic['prior_image_' + name] = stack_arithmetic(retained['r4/prior-image-diagnostic/' + name + '.json'])
    diagnostic = retained['r4/prior-image-diagnostic/result.json']
    require(diagnostic['status'] == 'PASS' and diagnostic['head'] == REVISIONS['r4'][0]
            and diagnostic['prior_image_commit'] == REVISIONS['r3'][0]
            and diagnostic['prior_inputs_unchanged'] is True and diagnostic['runtime_qualified'] is False
            and diagnostic['qualification_credit'] is False and diagnostic['new_native_executions'] == diagnostic['guest_executions'] == 0,
            'prior-image diagnostic scope')
    preflight = retained[PREFLIGHT]
    require(preflight['schema'] == 'heptakernel.a94-runtime101-private-tmp-preflight.v1'
            and preflight['status'] == 'PASS' and preflight['head'] == REVISIONS['r4'][0]
            and preflight['source_count'] == 548 and preflight['runtime_qualified'] is False
            and preflight['new_native_executions'] == preflight['guest_executions'] == 0
            and preflight['original_report_unchanged'] is True, 'preflight scope')
    artifact_receipt(preflight['prior_fail_report'], 'r4', r4, by_name)
    artifact_receipt(preflight['library'], 'r4', r4, by_name)
    require(preflight['decoder'] == r4['tools']['objdump'] == preflight['stack']['decoder'], 'preflight decoder receipt')
    require(preflight['stack']['library'] == preflight['library'], 'preflight stack/library receipt')
    for field, name in (('checker', 'tools/check_disk_init_boot_stack.py'),
                        ('policy', 'compatibility/disk-init-boot-stack-abi.json')):
        require(preflight['stack'][field] == r4['source_inputs'][name], 'preflight checker source receipt')
    library = retained['preflight_library_bytes']
    require(file_identity_from_bytes(library) == {k: preflight['library'][k] for k in ('bytes', 'sha256')}, 'preflight library bytes')
    text = elf_text(library)
    require(len(text) == preflight['text_bytes'] == 102146 and sha(text) == preflight['text_sha256']
            and preflight['decoded_instruction_count'] == 15969 and preflight['complete_byte_coverage'] is True,
            'preflight retained decode/actual text binding')
    stack = preflight['stack']
    require(stack['export_stack_bytes'] == 20312 and stack['with_one_boot_call_return_bytes'] == 20320
            and stack['required_stack_bytes'] == 3 * 20320 + 4096 == 65056
            and stack['fixed_stack_bytes'] == 65536 and stack['full_runtime_stack_proof_required'] is True,
            'preflight retained component-only stack scope')
    external = manifest['external_dependencies']
    require(len(external) == 3 and external[0]['kind'] == 'locked-compiler-caches'
            and external[0]['profiles'] == COMPILER_PROFILES and external[0]['portable_full_compile_claim'] is False,
            'external compiler declaration')
    digests = {row['sha256'] for row in by_name.values()}
    require(all(row['included'] is False for row in external), 'external dependency represented as bundled')
    require(external[1]['kind'] == 'locked-qemu' and external[1]['binary_sha256'] not in digests
            and external[1]['executed_by_this_package'] is False, 'QEMU exclusion')
    require(external[2]['kind'] == 'linux-cloexec-reference'
            and external[2]['original_report_sha256'] not in digests, 'private Linux reference exclusion')
    command = retained['r4/execution/result.json']['command']
    compiler_custody = {}
    for profile in COMPILER_PROFILES:
        option = '--core-compiler' if profile == 'core' else '--' + profile + '-compiler-dir'
        require(command.count(option) == 1, 'original compiler option missing or repeated')
        path = PurePosixPath(command[command.index(option) + 1])
        if profile != 'core':
            path /= 'compiler-rebuilt-2'
        row = r4['compiler_receipts'][str(path)]
        require(row['sha256'] not in digests, 'compiler cache unexpectedly bundled')
        compiler_custody[profile] = row
    require(len(compiler_custody) == 13, 'external compiler custody inventory')
    return dict(failures=failures, source_snapshot_git_binding=sources, dependency_stopped_groups=groups,
                retained_stack_arithmetic=arithmetic,
                r5_preflight=dict(status='PASS', scope='retained read-only decode of original failing library',
                    text_bytes=102146, decoded_instructions=15969, original_fail_report_unchanged=True,
                    runtime_qualified=False, additional_decoder_executions=0), external_dependencies=external,
                external_compiler_custody=compiler_custody)


def file_identity_from_bytes(raw):
    return dict(bytes=len(raw), sha256=sha(raw))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', type=Path, default=HERE.parents[1],
                        help='Git checkout retaining both original public commits')
    parser.add_argument('--output', type=Path, help='write a new small verification receipt; no artifacts are extracted')
    args = parser.parse_args()
    archive, sidecar_path = HERE/'evidence.tar.xz', HERE/'archive.json'
    self_before = file_identity(Path(__file__))
    sidecar_raw = sidecar_path.read_bytes()
    manifest, by_name, retained, privacy_count = read_archive(archive, json.loads(sidecar_raw))
    findings = verify_failures(manifest, by_name, retained, args.repository.resolve())
    require(sidecar_path.read_bytes() == sidecar_raw and file_identity(Path(__file__)) == self_before,
            'verifier or sidecar changed during readback')
    result = dict(schema='heptakernel.runtime101-failure-evidence-readback.v1', status='PASS',
        archive=dict(name=archive.name, bytes=ARCHIVE_BYTES, sha256=ARCHIVE_SHA256),
        manifest=dict(bytes=MANIFEST_BYTES, sha256=MANIFEST_SHA256), verifier=self_before,
        **EXPECTED_COUNTS, all_blobs_streamed_and_hashed=True, generated_json_blobs_checked=privacy_count,
        excluded_identity_field_names_absent=True, archive_members_extracted=0, symlinks_followed=0,
        additional_native_executions=0, additional_guest_executions=0, additional_decoder_executions=0,
        runtime_qualified=False, qualification_credit=False, full_linux_acceptance='HOLD', **findings)
    raw = encoded(result)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('xb') as stream:
            stream.write(raw)
    print(raw.decode(), end='')


if __name__ == '__main__':
    main()
