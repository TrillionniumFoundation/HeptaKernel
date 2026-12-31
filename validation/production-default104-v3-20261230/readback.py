#!/usr/bin/env python3
"""Read completed default104 evidence as files; run no build or verifier."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import stat
import tarfile

WORK = '/home/qian-qi/heptakernel-0095-work'
ACTIVE = WORK+'/HeptaKernel'
PARENT = '1ce3846d04747ebdec7ee3509485196e336286d1'
TREE = '6b3f7c90927038ffc0f6acce8fb0c1348ef09b57'
FROZEN = '450a7dafa9d8e6957291b7597082ba612afea89d'
MANIFEST_SHA = '2554b0634a5f5cdffd5152228e5d40d9823df53bc7988e51c512dfadb6e53eb8'
CONTROLLER_SHA = '1a5f2821d2504758587358a1cc87c4b99d2871c717a83967eba287a5232587f2'
QUALIFICATION_SHA = '5dfc7cbaee005e80f94737192e09e095dd2f4e91a1b482a4fcf099502458eabe'
INVENTORY_SHA = 'fb2fa036cba5c4d15329130f3b218de843d12934d62f8c7dfb52383df7dbebba'
PREFLIGHT_STAGES = [
    'original-head', 'original-tracked-status', 'original-index-diff',
    'index-before-parent-import', 'remote-before-parent-import', 'fetch-fixed-parent',
    'fixed-parent-commit', 'fixed-parent-tree', 'head-after-parent-import',
    'index-after-parent-import', 'status-after-parent-import',
    'parent-retains-published104', 'frozen-source-tree', 'parent-source-tree',
    'parent-candidate-tree', 'remote-after-source-preflight']
ADOPTION_STAGES = PREFLIGHT_STAGES + [
    'remote-before-local-source-update', 'checkout-reviewed-parent', 'updated-head',
    'updated-parent-status', 'candidate-apply-check', 'apply-reviewed-nine-files',
    'candidate-changed-paths', 'candidate-index-diff', 'fresh-default104-bare-make-adoption',
    'final-head', 'final-changed-paths', 'final-index-diff', 'remote-after-adoption']


def require(value, message):
    if not value:
        raise ValueError(message)


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=pairs)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()


def file_identity(path):
    first = path.lstat()
    require(stat.S_ISREG(first.st_mode), 'regular file required: '+str(path))
    raw = path.read_bytes()
    last = path.lstat()
    require((first.st_dev, first.st_ino, first.st_size, first.st_mtime_ns, first.st_mode) ==
            (last.st_dev, last.st_ino, last.st_size, last.st_mtime_ns, last.st_mode),
            'file changed during read')
    return dict(bytes=len(raw), sha256=digest(raw), mode=stat.S_IMODE(first.st_mode))


def tree_rows(raw):
    rows = {}
    for item in raw.split(b'\0'):
        if not item:
            continue
        metadata, name = item.split(b'\t', 1)
        mode, kind, blob = metadata.decode().split()
        name = name.decode()
        require(kind == 'blob' and name not in rows, 'source tree record differs')
        rows[name] = dict(mode=mode, git_blob=blob)
    return rows


def check_identity(raw, expected, mode=None):
    require(type(expected['bytes']) is int and len(raw) == expected['bytes'] and
            digest(raw) == expected['sha256'], 'retained bytes/hash differ')
    if mode is not None and 'mode' in expected:
        require(type(expected['mode']) is int and mode == expected['mode'], 'retained mode differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--live', action='store_true')
    args = parser.parse_args()
    directory = args.directory.resolve(strict=True)
    require(not os.path.lexists(args.output), 'preserve prior reader output')
    manifest = decode((directory/'manifest.json').read_bytes())
    archive = directory/'raw-evidence.tar.xz'
    archive_id = file_identity(archive)
    require(manifest['schema'] == 'heptakernel.default104-v3.completed-adoption-retention.v1' and
            manifest['status'] == 'ALL_ARCHIVE_AND_ORIGINAL_BYTES_MODES_MATCH' and
            all(archive_id[k] == manifest['archive'][k] for k in ('bytes', 'sha256')),
            'retention archive identity differs')
    expected, bodies, modes = manifest['files'], {}, {}
    with tarfile.open(archive, 'r:xz') as stream:
        for item in stream:
            require(item.isfile() and item.name in expected and item.name not in bodies and
                    not item.name.startswith('/') and '..' not in Path(item.name).parts,
                    'regular unique relative member required')
            raw = stream.extractfile(item).read()
            check_identity(raw, expected[item.name], item.mode)
            require(item.size == len(raw), 'tar member length differs')
            bodies[item.name], modes[item.name] = raw, item.mode
    require(set(bodies) == set(expected) and len(bodies) == manifest['member_count'] and
            sum(map(len, bodies.values())) == manifest['logical_bytes'], 'complete archive set differs')
    if args.live:
        for name, row in expected.items():
            actual = file_identity(Path(row['path']))
            require(all(actual[k] == row[k] for k in ('bytes', 'sha256', 'mode')) and
                    Path(row['path']).read_bytes() == bodies[name], 'complete live/member differs')

    def document(name):
        return decode(bodies[name])

    fixed = {'inputs/reviewed-manifest-r3.json': MANIFEST_SHA,
             'inputs/controller-v3-r2.py': CONTROLLER_SHA,
             'inputs/original-qualification.json': QUALIFICATION_SHA,
             'inputs/original-605-mode-inventory.json': INVENTORY_SHA}
    for name, sha in fixed.items():
        require(digest(bodies[name]) == sha, 'fixed original/review input differs')
    reviewed = document('inputs/reviewed-manifest-r3.json')
    qualification = document('inputs/original-qualification.json')
    inventory = document('inputs/original-605-mode-inventory.json')
    require(reviewed['expected_main'] == PARENT and reviewed['expected_tree'] == TREE,
            'reviewed source parent differs')
    require(qualification['status'] == 'PASS' and qualification['original_pipeline_total_guest_boots'] == 48,
            'original qualification differs')
    native = inventory['source_inputs']
    require(inventory['source_commit'] == FROZEN and inventory['differences'] == [] and len(native) == 605,
            'original native inventory differs')
    for name, row in native.items():
        require(row['path'] == ACTIVE+'/'+name and row['mode'] == 0o600,
                'original absolute native source path/mode differs')
        check_identity(bodies['native-source/'+name], row, modes['native-source/'+name])
    candidate_names = set(reviewed['candidate_files'])
    require(len(candidate_names) == 9 and not candidate_names.intersection(native),
            'candidate/frozen source boundary differs')
    for name, row in reviewed['candidate_files'].items():
        raw = bodies['candidate/'+name]
        check_identity(raw, row)
        require(git_blob(raw) == row['git_blob'], 'candidate Git identity differs')
    make = bodies['candidate/Makefile']
    include, new, old = (b'include tools/hia_production_boot_v2.mk\n',
                         b'all: production-kernel-v2\n', b'all: production-kernel\n')
    require(make.count(include) == make.count(new) == 1, 'default104 Make selector differs')
    base_make = make.replace(include, b'', 1).replace(new, old, 1)
    check_identity(base_make, reviewed['base_files']['Makefile'])
    require(git_blob(base_make) == reviewed['base_files']['Makefile']['git_blob'],
            'whole Make inverse differs')
    readme = bodies['candidate/README.md'].decode()
    old, new = reviewed['readme_frontier']['before'], reviewed['readme_frontier']['after']
    require(readme.count(new) == 1, 'unique reviewed README frontier required')
    base_readme = readme.replace(new, old, 1).encode()
    check_identity(base_readme, reviewed['base_files']['README.md'])
    require(git_blob(base_readme) == reviewed['base_files']['README.md']['git_blob'],
            'whole README inverse differs')

    reports = {}
    for role, expected_status, stages in (
        ('preflight', 'SOURCE_PREFLIGHT_PASS_NO_ADOPTION', PREFLIGHT_STAGES),
        ('adoption', 'CURRENT_ENTRY_CONTINUITY_PASS', ADOPTION_STAGES)):
        report, summary, terminal = (document(role+'/'+name) for name in
                                    ('report.json', 'summary.json', 'terminal.json'))
        require(report['schema'] == 'heptakernel.default104-current-entry-continuity.v3' and
                report['status'] == summary['status'] == terminal['status'] == expected_status,
                'controller phase status differs')
        require(summary == {k: v for k, v in report.items()
                            if k not in ('processes', 'native_source_inputs')}, 'full summary projection differs')
        require(report['native_source_inputs'] == native and report['expected_main'] == PARENT and
                report['source_commit_before'] == FROZEN, 'phase source binding differs')
        seal = terminal['terminal_seal']
        require(seal == report['terminal_seal'] and seal['no_active_children'] is True and
                seal['recorded_signals'] == seal['pending_signals'] == [], 'terminal cancellation differs')
        for filename, key in (('report.json', 'report'), ('summary.json', 'summary')):
            check_identity(bodies[role+'/'+filename], terminal[key], modes[role+'/'+filename])
        processes = report['processes']
        require([p['stage'] for p in processes] == stages, 'complete process stage sequence differs')
        for index, process in enumerate(processes):
            normal = process['status'] == 'PASS' and type(process['exit']) is int and process['exit'] == 0 and \
                     type(process['pid']) is int and process['pid'] > 0 and \
                     process['popen_attempted'] is True and process['terminal_observed'] is True and \
                     process['process_group_stopped'] is True and process['cleanup_errors'] == []
            optional_remote_failure = role == 'adoption' and index == len(stages)-1 and \
                process['stage'] == 'remote-after-adoption' and process['category'] == 'git' and \
                process['status'] == 'FAIL' and report['publication_status'] == 'REMOTE_READBACK_PENDING' and \
                isinstance(report.get('publication_readback_error'), dict) and \
                (process['pid'] is None or
                 (process['exit'] is not None and process['process_group_stopped'] is True))
            require(normal or optional_remote_failure, 'actual child failed before adoption closure')
            require(process['signals_before'] == process['signals_after'] == [], 'child cancellation recorded')
            require(process['cwd'] == ACTIVE and process['start_new_session'] is True,
                    'actual process route differs')
            if process['pid'] is not None:
                require(type(process['pid']) is int and process['pid'] > 0 and
                        process['popen_attempted'] is True, 'actual child PID/attempt differs')
            for stream in ('stdout', 'stderr'):
                value = process[stream]
                if value is None:
                    require(optional_remote_failure and process['pid'] is None,
                            'missing completed child stream')
                    continue
                key = role+'/'+process['stage']+'.'+stream
                require(value['path'] == WORK+'/default104-v3-'+role+'-r1/'+process['stage']+'.'+stream,
                        'stream absolute path differs')
                check_identity(bodies[key], value, modes[key])
        require(bodies[role+'/original-head.stdout'] == (FROZEN+'\n').encode() and
                bodies[role+'/fixed-parent-commit.stdout'] == (PARENT+'\n').encode() and
                bodies[role+'/fixed-parent-tree.stdout'] == (TREE+'\n').encode() and
                bodies[role+'/head-after-parent-import.stdout'] == (FROZEN+'\n').encode(),
                'fixed Git source identities differ')
        require(bodies[role+'/index-before-parent-import.stdout'] ==
                bodies[role+'/index-after-parent-import.stdout'], 'original index changed during fetch')
        for stage in ('original-tracked-status', 'original-index-diff', 'status-after-parent-import'):
            require(bodies[role+'/'+stage+'.stdout'] == b'', 'original tracked state was not clean')
        raw_tree = bodies[role+'/frozen-source-tree.stdout']
        require(raw_tree == bodies[role+'/parent-source-tree.stdout'], 'whole605 source tree differs')
        expected_tree = {name: dict(mode='100644', git_blob=git_blob(bodies['native-source/'+name]))
                         for name in native}
        require(tree_rows(raw_tree) == expected_tree, 'Git/raw605 byte correspondence differs')
        require(tree_rows(bodies[role+'/parent-candidate-tree.stdout']) ==
                {name: dict(mode='100644', git_blob=row['git_blob'])
                 for name, row in reviewed['base_files'].items()}, 'nine Git preimages differ')
        reports[role] = report

    preflight, adoption = reports['preflight'], reports['adoption']
    for key in ('bare_make_attempts', 'bare_make_returns'):
        require(type(preflight[key]) is int and preflight[key] == 0 and
                type(adoption[key]) is int and adoption[key] == 1, 'actual Make counters differ')
    make_rows = [p for p in adoption['processes'] if p['category'] == 'one-bare-make-adoption']
    require(len(make_rows) == 1 and make_rows[0]['argv'] == [
        '/usr/bin/make', '--no-print-directory', 'HIA_PRODUCTION_V2_PYTHON=/usr/bin/python3',
        'HIA_PRODUCTION_V2_OUTPUT='+WORK+'/default104-v3-entry-r1',
        'HIA_PRODUCTION_V2_TOOLCHAIN_REPORT=',
        'HIA_PRODUCTION_V2_ADOPT_BUILD_REPORT='+WORK+'/cold-memory-v1/runtime104/report.json'],
        'one actual bare Make argv differs')
    require(all(p['category'] == 'git' for p in preflight['processes']) and
            all(p['category'] == 'git' or p is make_rows[0] for p in adoption['processes']),
            'unreviewed controller process category')
    for stage in ('candidate-changed-paths', 'final-changed-paths'):
        require(set(bodies['adoption/'+stage+'.stdout'].decode().splitlines()) == candidate_names,
                'actual nine changed paths differ')
    require(bodies['adoption/final-head.stdout'] == (PARENT+'\n').encode() and
            bodies['adoption/candidate-index-diff.stdout'] ==
            bodies['adoption/final-index-diff.stdout'] == b'', 'final source/index differs')
    for key in ('new_guest_executions', 'new_compiler_invocations', 'new_native_calls',
                'original_guest_boots_repeated'):
        require(type(adoption[key]) is int and adoption[key] == 0, 'reported new execution scope differs')
    local_result = document('adoption/adoption-result.json')
    check_identity(bodies['adoption/adoption-result.json'], adoption['adoption_result'],
                   modes['adoption/adoption-result.json'])
    require(local_result['status'] == 'CURRENT_ENTRY_CONTINUITY_PASS' and
            local_result['adoption_status'] == adoption['adoption_status'] == 'PASS' and
            local_result['processes'] == adoption['processes'][:-1],
            'first adopted result or later-only remote observation differs')
    entry = document('entry/report.json')
    original = qualification['original_candidates']['memory']
    require(entry['status'] == 'BUILT' and entry['mode'] == 'adopted' and
            type(entry['native_objects']) is int and entry['native_objects'] == 104 and
            entry['composition_report'] == original['build_report'] and
            entry['kernel'] == adoption['kernel'] == local_result['kernel'] == original['kernel'] and
            entry['new_guest_executions'] == 0 and len(entry['commands']) == 1,
            'exact original104 image/composition continuity differs')
    check_identity(bodies['entry/report.json'], adoption['entry_report'], modes['entry/report.json'])
    command = entry['commands'][0]
    require(command['stage'] == 'verify-runtime104' and command['timeout_seconds'] == 7200 and
            command['exit'] == 0 and command['process_group_stopped'] is True and
            command['cleanup_error'] is None and command['error'] is None and
            command['argv'] == ['/usr/bin/python3.12', '-I', '-S', '-B',
              ACTIVE+'/tools/build_disk_init_memory_commit_runtime_v1.py', '--verify-only',
              WORK+'/cold-memory-v1/runtime104/report.json'], 'original verifier process differs')
    for stream in ('stdout', 'stderr'):
        check_identity(bodies['entry/verify-runtime104.'+stream], command[stream],
                       modes['entry/verify-runtime104.'+stream])
    for name, row in entry['source_inputs'].items():
        require(row['path'] == ACTIVE+'/'+name, 'entry absolute source path differs')
        check_identity(bodies['entry/inputs/'+name], row)
        if name in native:
            require(bodies['entry/inputs/'+name] == bodies['native-source/'+name], 'entry/native source differs')
        if name in candidate_names:
            require(bodies['entry/inputs/'+name] == bodies['candidate/'+name], 'entry/candidate source differs')
    require(len(adoption['host_tool_inputs']) == 10, 'complete original host tool set required')
    for path, row in adoption['host_tool_inputs'].items():
        name = 'original-host-tools/'+path.lstrip('/')
        check_identity(bodies[name], row, modes[name])
    original_receipts = {}
    def collect(value):
        if isinstance(value, dict):
            if set(value) == {'path', 'bytes', 'sha256'}:
                require(value['path'] not in original_receipts or original_receipts[value['path']] == value,
                        'conflicting original receipt')
                original_receipts[value['path']] = value
            else:
                for child in value.values(): collect(child)
        elif isinstance(value, list):
            for child in value: collect(child)
    collect(qualification)
    require(len(original_receipts) == 16, 'original complete16 receipt set differs')
    for path, row in original_receipts.items():
        name = 'original-receipts/'+str(Path(path).relative_to(WORK))
        check_identity(bodies[name], row)

    parts = decode((directory/'parts.json').read_bytes())
    require(parts['schema'] == 'heptakernel.default104-v3.archive-parts.v1' and
            parts['archive_name'] == 'raw-evidence.tar.xz' and parts['chunk_size'] == 8388480 and
            all(parts['archive'][k] == archive_id[k] for k in ('bytes', 'sha256')),
            'one logical archive parts declaration differs')
    joined = hashlib.sha256()
    offset = 0
    with archive.open('rb') as original_stream:
        for i, row in enumerate(parts['parts']):
            require(row['name'] == 'raw-evidence.tar.xz.part-'+str(i).zfill(3) and row['offset'] == offset,
                    'part ordering differs')
            raw = (directory/row['name']).read_bytes()
            check_identity(raw, row)
            require(0 < len(raw) <= 8388480 and original_stream.read(len(raw)) == raw,
                    'part slice/original bytes differ')
            require(i == len(parts['parts'])-1 or len(raw) == 8388480, 'non-final chunk size differs')
            joined.update(raw)
            offset += len(raw)
        require(original_stream.read(1) == b'', 'uncovered archive tail')
    require(offset == archive_id['bytes'] and joined.hexdigest() == archive_id['sha256'],
            'complete parts identity differs')
    for filename, key in (('restore.py', 'restorer'), ('manifest.json', 'source_manifest')):
        check_identity((directory/filename).read_bytes(), parts[key])
    assembly = decode((directory/'assembly-readback.json').read_bytes())
    require(assembly['status'] == 'EXACT_SPLIT_REASSEMBLY_READBACK_PASS' and
            assembly['compared_bytes'] == archive_id['bytes'] and assembly['one_logical_archive'] is True and
            assembly['archive_repacked'] is False and
            assembly['original_archive'] == assembly['restored_archive'] == parts['archive'],
            'actual assembly readback differs')
    process = decode((directory/'assembly-process.json').read_bytes())
    retained_delivery = WORK+'/default104-v3-delivery-r1'
    require(manifest['archive']['path'] == retained_delivery+'/raw-evidence.tar.xz',
            'original retention directory differs')
    require(process == assembly['actual_restore_command'] and
            type(process['exit']) is int and process['exit'] == 0 and
            process['error'] is None and process['cleanup_errors'] == [] and
            type(process['pid']) is int and process['pid'] > 0 and
            process['argv'] == ['/usr/bin/python3.12', '-I', '-S', '-B',
                retained_delivery+'/restore.py', '--directory', retained_delivery,
                '--output', retained_delivery+'/assembled-readback.tar.xz'] and
            process['cwd'] == retained_delivery and process['timeout_seconds'] == 300 and
            process['category'] == 'file-only-original-archive-restoration' and
            process['start_new_session'] is False and
            process['inherited_supervisor_process_group'] is True and
            type(process['duration_monotonic_ns']) is int and
            process['duration_monotonic_ns'] >= 0,
            'actual restoration process receipt differs')
    for stream in ('stdout', 'stderr'):
        check_identity((directory/('assembly.'+stream)).read_bytes(), process[stream])
    actual_restoration = decode((directory/'assembly.stdout').read_bytes())
    require(actual_restoration == assembly['actual_restore_result'] ==
            dict(status='EXACT_ARCHIVE_RESTORED',
                 output=retained_delivery+'/assembled-readback.tar.xz',
                 archive=parts['archive'], parts=len(parts['parts'])),
            'actual restoration stdout differs')
    require(assembly['schema'] == 'heptakernel.default104-v3.archive-assembly-readback.v1' and
            assembly['part_count'] == len(parts['parts']), 'assembly schema/count differs')
    for filename, key in (('parts.json', 'parts_manifest'), ('manifest.json', 'source_manifest'),
                          ('restore.py', 'restorer')):
        check_identity((directory/filename).read_bytes(), assembly[key])
    result = dict(schema='heptakernel.default104-v3.independent-file-readback.v1',
        status='COMPLETE_DEFAULT104_ADOPTION_ARCHIVE_AND_PARTS_READBACK_PASS',
        archive=archive_id, member_count=len(bodies), logical_bytes=sum(map(len,bodies.values())),
        checked_original_live_files=len(bodies) if args.live else 0,
        original605_source_files=605, reviewed_candidate_files=9,
        original_qualification_receipts=16, original_host_tools=10,
        preflight_git_processes=16, adoption_processes=len(ADOPTION_STAGES),
        actual_bare_make_attempts=1, actual_original104_verifier_calls=1,
        original_48_boots_repeated=0, native_objects=104, kernel=entry['kernel'],
        adopted_source_parent=PARENT, publication_status=adoption['publication_status'],
        parts=len(parts['parts']), actual_file_restoration_processes=1,
        reader_executes=dict(make=0, compilers=0, decoders=0, native=0, guests=0),
        reader_imports_repository_code=False, reader=file_identity(Path(__file__).resolve()),
        retained_original_image_only=True, full_linux_acceptance='HOLD')
    with args.output.open('x') as stream:
        json.dump(result,stream,sort_keys=True,indent=2,allow_nan=False)
        stream.write('\n')
    require(decode(args.output.read_bytes()) == result, 'reader output readback differs')
    print(json.dumps(result,sort_keys=True))


if __name__ == '__main__':
    main()
