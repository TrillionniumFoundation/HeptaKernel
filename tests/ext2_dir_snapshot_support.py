#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualification and guarded native transport for ext2 directory snapshots."""
from __future__ import annotations
import hashlib, io, json, shutil, stat, struct, sys, tarfile
from pathlib import Path, PurePosixPath
if not __debug__ or sys.flags.optimize:
    raise SystemExit('ext2 snapshot verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import linux_dirent64_batch_support as common
SOURCE = ROOT / 'src/ext2_dir_snapshot.hepta'
ABI = ROOT / 'compatibility/native-ext2-dir-snapshot-abi.json'
LINUX_LOCK = ROOT / 'compatibility/native-ext2-dir-snapshot-linux-lock.json'
FIXTURE_LOCK = ROOT / 'compatibility/native-ext2-dir-snapshot-fixture-lock.json'
FIXTURE_ARCHIVE = ROOT / 'tests/fixtures/ext2_dir_snapshot_reference.tar.xz'
EXPORT = 'native_ext2_dir_snapshot'
identity, sha, write_json = common.identity, common.sha, common.write_json
run_logged, observe = common.run_logged, common.observe
elf, abi_records = common.elf, common.abi_records
bundle, gate_call_guarded = common.bundle, common.gate_call_guarded

def source_paths():
    lock = json.loads(LINUX_LOCK.read_bytes())
    return sorted(set(common.source_paths()) | {
        SOURCE, ABI, LINUX_LOCK, FIXTURE_LOCK, FIXTURE_ARCHIVE, Path(__file__).resolve(),
        ROOT / 'tests/test_ext2_dir_snapshot.py',
        *(ROOT / 'tests/linux_reference/ext2_dir_snapshot_locked' / r['path'] for r in lock['files'])})

def fixture_reference():
    lock = json.loads(FIXTURE_LOCK.read_bytes())
    assert lock['schema'] == 'heptakernel.native-ext2-dir-snapshot-reference-fixture.v1'
    assert lock['archive_path'] == str(FIXTURE_ARCHIVE.relative_to(ROOT))
    raw = FIXTURE_ARCHIVE.read_bytes()
    assert len(raw) == lock['archive']['bytes'] and sha(raw) == lock['archive']['sha256']
    payload = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:xz') as archive:
        members = archive.getmembers()
        assert len(members) == lock['members'] == 126 and len({m.name for m in members}) == 126
        for member in members:
            p = PurePosixPath(member.name)
            assert member.isfile() and not member.issym() and not member.islnk()
            assert not p.is_absolute() and '..' not in p.parts
        manifest_raw = archive.extractfile('manifest.json').read()
        assert len(manifest_raw) == lock['manifest']['bytes'] and sha(manifest_raw) == lock['manifest']['sha256']
        manifest = json.loads(manifest_raw)
        expected = {'payload/' + row['path']: row for row in manifest['files']}
        assert len(expected) == len(manifest['files']) == 125
        assert {m.name for m in members} == set(expected) | {'manifest.json'}
        for member in members:
            if member.name == 'manifest.json':
                continue
            data = archive.extractfile(member).read()
            row = expected[member.name]
            assert len(data) == member.size == row['bytes']
            assert stat.S_IMODE(member.mode) == row['mode'] and sha(data) == row['sha256']
            payload[member.name.removeprefix('payload/')] = data
    report_raw = payload['report.json']
    assert len(report_raw) == lock['original_report']['bytes'] and sha(report_raw) == lock['original_report']['sha256']
    report = json.loads(report_raw)
    assert report['schema'] == 'heptakernel.ext2-directory-independent-images.v1' and report['status'] == 'PASS'
    assert report['commands'] == lock['original_e2fsprogs_commands'] == 28
    assert report['actual_guest_executions'] == report['actual_native_calls'] == report['actual_hia_compilations'] == 0
    statuses = [n for n in payload if n.startswith('commands/') and n.endswith('/status.json')]
    assert len(statuses) == 28
    for name in statuses:
        row = json.loads(payload[name]); prefix = name.removesuffix('status.json')
        assert row['exit_code'] == 0 and prefix + 'command.json' in payload
        for stream in ('stdout', 'stderr'):
            data = payload[prefix + stream]
            assert len(data) == row[stream]['bytes'] and sha(data) == row[stream]['sha256']
    assert len(report['fixtures']) == lock['fixtures'] == 6
    result = []
    for row in report['fixtures']:
        block = row['block_bytes']
        assert block in (1024, 2048, 4096) and row['directory'] in ('/', '/lost+found')
        tag = 'root' if row['directory'] == '/' else 'lost-found'
        data = payload[str(block) + '/' + tag + '.directory.bin']
        assert len(data) == row['raw']['bytes'] and sha(data) == row['raw']['sha256']
        superblock = payload[str(block) + '/superblock.bin']
        assert len(superblock) == 1024 and struct.unpack_from('<H', superblock, 56)[0] == 0xEF53
        exponent = struct.unpack_from('<I', superblock, 24)[0]
        assert exponent <= 2 and (1024 << exponent) == block
        assert struct.unpack_from('<I', superblock, 0)[0] == row['inode_count']
        assert bool(struct.unpack_from('<I', superblock, 96)[0] & 2) == row['has_filetype']
        result.append(dict(name=str(block) + '-' + tag, metadata=row, directory=data,
                           listing=payload['commands/' + str(block) + '-' + tag + '-listing/stdout']))
    assert {(r['metadata']['block_bytes'], r['metadata']['directory']) for r in result} == {
        (b, n) for b in (1024, 2048, 4096) for n in ('/', '/lost+found')}
    return result, dict(archive=identity(FIXTURE_ARCHIVE), original_report_sha256=sha(report_raw),
        original_e2fsprogs_commands=28, archive_members_rechecked=126, fixtures=6,
        original_raw_receipts_rewritten=False, new_e2fsprogs_commands=0,
        linux_ext2_mount_or_syscalls_claimed=False)

def check_contract():
    contract = json.loads(ABI.read_bytes())
    assert contract['schema'] == 'heptakernel.native-ext2-dir-snapshot-abi.v1'
    assert contract['export'] == EXPORT and contract['effect_mask'] == 14 and contract['metadata_contract'] == 1
    assert contract['parameters'] == ['directory:readbuf', 'request:mutbuf', 'output:mutbuf']
    assert contract['request']['exact_bytes'] == 48 and contract['request']['capacity'] == [1, 64]
    assert contract['request']['block_bytes'] == [1024, 2048, 4096]
    assert contract['directory']['bytes_max'] == 1048576 and contract['output']['slot_bytes'] == 4128
    assert not contract['default_runtime_integrated'] and contract['full_linux_acceptance'] == 'HOLD'
    lock = json.loads(LINUX_LOCK.read_bytes())
    assert lock['schema'] == 'heptakernel.ext2-directory-snapshot-linux-reference.v1'
    assert lock['commit'] == contract['linux_reference']['commit'] == '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert len(lock['files']) == 4
    for row in lock['files']:
        data = (ROOT / 'tests/linux_reference/ext2_dir_snapshot_locked' / row['path']).read_bytes()
        assert len(data) == row['bytes'] and sha(data) == row['sha256']
        assert hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest() == row['git_blob_sha1']
    _, fixtures = fixture_reference()
    return dict(abi=identity(ABI), linux_lock=identity(LINUX_LOCK), fixture_lock=identity(FIXTURE_LOCK),
                fixture_reference=fixtures, downstream_contract=common.check_contract())
def compile_twice(compiler, output, source, name, exported=EXPORT):
    output.mkdir(parents=True, exist_ok=False)
    path = output / (name + '.hepta'); path.write_bytes(source)
    raws = [run_logged(output, name + '.compile-' + str(i), [compiler],
                       stdin=source, env={'PATH': ''}) for i in range(2)]
    assert raws[0] == raws[1] and raws[0].startswith(b'\x7fELF')
    obj = output / (name + '.o'); obj.write_bytes(raws[0])
    records = abi_records(obj); assert len(records) == 1
    row = records[0]
    assert row['kind'] == 2 and row['name'] == exported and row['parameters'] == [6, 7, 7]
    assert row['result'] == 1 and row['effects'] == 14 and row['register_words'] == 6
    assert row['calls'] == 0 and row['contract'] == 1
    parsed = elf(raws[0])
    assert all(r['size'] == 0 for n, r in parsed['sections'].items() if n.startswith('.rel'))
    assert {n for n, r in parsed['symbols'].items() if r['info'] == 18 and r['section'] == 1} == {exported}
    return dict(source=identity(path), object=identity(obj), compiler=identity(compiler), export=exported,
        identical_real_compilations=2, abi=records,
        commands=[identity(output / (name + '.compile-' + str(i) + '.command.json')) for i in range(2)],
        statuses=[identity(output / (name + '.compile-' + str(i) + '.status.json')) for i in range(2)],
        outputs=[identity(output / (name + '.compile-' + str(i) + '.stdout')) for i in range(2)],
        text_bytes=len(parsed['sections']['.text']['data']), text_sha256=sha(parsed['sections']['.text']['data']))

def verify_compiled(compiled, source):
    assert compiled['identical_real_compilations'] == 2
    assert Path(compiled['source']['path']).read_bytes() == source
    for field in ('source', 'object', 'compiler'):
        assert identity(compiled[field]['path']) == compiled[field]
    raw = Path(compiled['object']['path']).read_bytes()
    assert abi_records(compiled['object']['path']) == compiled['abi']
    parsed = elf(raw)
    assert sha(parsed['sections']['.text']['data']) == compiled['text_sha256']
    assert len(parsed['sections']['.text']['data']) == compiled['text_bytes']
    assert len(compiled['commands']) == len(compiled['statuses']) == len(compiled['outputs']) == 2
    for command, status, stdout in zip(compiled['commands'], compiled['statuses'], compiled['outputs']):
        for row in (command, status, stdout):
            assert identity(row['path']) == row
        c = json.loads(Path(command['path']).read_bytes()); s = json.loads(Path(status['path']).read_bytes())
        assert c['argv'] == [compiled['compiler']['path']] and c['environment'] == {'PATH': ''}
        assert c['stdin_bytes'] == len(source) and c['stdin_sha256'] == sha(source)
        assert s['status'] == 'PASS' and s['exit_code'] == 0 and s['process_started'] is True
        assert not s['timed_out'] and s['output_capture_complete']
        assert Path(stdout['path']).read_bytes() == raw

def admit_link(gate, compiled, output, activity):
    output.mkdir(parents=True, exist_ok=False)
    original = Path(compiled['object']['path'])
    with common.sealed_objects([original], [compiled['object']['sha256']]) as sealed:
        payload = bundle(sealed['payloads']); (output / 'bundle.bin').write_bytes(payload)
        code, result, workspace, memory = gate_call_guarded(gate, payload)
        activity['actual_native_gate_calls'] += 1
        (output / 'gate-output.bin').write_bytes(result); (output / 'gate-workspace.bin').write_bytes(workspace)
        assert code == 0 and result[:40] == b'HIALVO01' + struct.pack('<QQQQ', 1, 1, 0, 0)
        shared = output / 'module.so'
        assert not run_logged(output, 'nm-object', ['nm', '-u', sealed['paths'][0]],
                              pass_fds=sealed['descriptors']).strip()
        run_logged(output, 'link', ['ld', '-shared', '--no-undefined', '-Bsymbolic',
                   '-z', 'noexecstack', '-o', shared, sealed['paths'][0]], pass_fds=sealed['descriptors'])
        common.verify_originals([original], sealed['payloads'])
    assert not run_logged(output, 'nm-shared', ['nm', '-u', shared]).strip()
    library, function, binding = common.load_shared(shared, original, compiled['export'])
    return library, function, dict(shared=identity(shared), binding=binding, prelink_code=code,
        native_gate_memory=memory, same_sealed_bytes_admitted_and_linked=True,
        bundle=identity(output / 'bundle.bin'), gate_output=identity(output / 'gate-output.bin'),
        gate_workspace=identity(output / 'gate-workspace.bin'))

def build(core, views, output, activity):
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-ext2-dir-snapshot-build.v1', status='BUILDING',
        output=str(output), actual_guest_executions=0, default_runtime_integrated=False, full_linux_acceptance='HOLD')
    try:
        report['contract'] = check_contract()
        report['sources'] = {str(p): identity(p) for p in source_paths()}
        report['toolchains'] = common.qualify(core, views)
        report['host_tools'] = {n: identity(Path(shutil.which(n)).resolve()) for n in ('ld', 'nm')}
        report['python'] = dict(executable=identity(sys.executable), version=sys.version)
        for p in source_paths():
            target = output / 'inputs' / p.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(p.read_bytes())
        compiler = Path(views).resolve() / 'compiler-rebuilt-2'
        snapshot = compile_twice(compiler, output / 'snapshot', SOURCE.read_bytes(), 'snapshot')
        report['snapshot_compiled'] = snapshot
        emitter = compile_twice(compiler, output / 'emitter', common.SOURCE.read_bytes(), 'emitter', common.EXPORT)
        report['emitter_compiled'] = emitter
        gate_library, gate, gate_report = common.make_gate(Path(core).resolve(), output / 'gate')
        report['gate'] = gate_report
        library, function, linked = admit_link(gate, snapshot, output / 'snapshot-admission', activity)
        report['snapshot_linked'] = linked
        elibrary, emitter_function, elinked = admit_link(gate, emitter, output / 'emitter-admission', activity)
        report['emitter_linked'] = elinked
        report['status'] = 'COMPILED'; verify_build(report)
        return report, (gate_library, gate, library, function, elibrary, emitter_function)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        write_json(output / 'build-report.json', report)
def verify_build(report):
    assert report['schema'] == 'heptakernel.native-ext2-dir-snapshot-build.v1' and report['status'] == 'COMPILED'
    assert report['contract'] == check_contract()
    assert set(report['sources']) == set(map(str, source_paths()))
    output = Path(report['output'])
    for name, row in report['sources'].items():
        assert identity(name) == row
        assert (output / 'inputs' / Path(name).relative_to(ROOT)).read_bytes() == Path(name).read_bytes()
    tools = report['toolchains']
    assert common.qualify(tools['core_binary']['path'], Path(tools['views_binary']['path']).parent) == tools
    for row in [*report['host_tools'].values(), report['python']['executable']]:
        assert identity(row['path']) == row
    for name, source in (('snapshot', SOURCE.read_bytes()), ('emitter', common.SOURCE.read_bytes())):
        compiled, linked = report[name + '_compiled'], report[name + '_linked']
        assert compiled['compiler'] == tools['views_binary']; verify_compiled(compiled, source)
        for field in ('shared', 'bundle', 'gate_output', 'gate_workspace'):
            assert identity(linked[field]['path']) == linked[field]
        assert Path(linked['bundle']['path']).read_bytes() == bundle([Path(compiled['object']['path']).read_bytes()])
        assert Path(linked['gate_output']['path']).read_bytes()[:40] == b'HIALVO01' + struct.pack('<QQQQ', 1, 1, 0, 0)
    assert report['gate']['source'] == identity(common.GATE_SOURCE)
    for field in ('object', 'shared'):
        assert identity(report['gate'][field]['path']) == report['gate'][field]

def compilation_counts(output):
    groups = {k: [] for k in ('snapshot', 'emitter', 'control', 'gate')}
    for p in sorted(output.rglob('*.command.json')):
        relative = p.relative_to(output).parts; name = p.name.removesuffix('.command.json')
        if len(relative) == 3 and relative[0] == 'build' and relative[1] in ('snapshot', 'emitter') and name.startswith(relative[1] + '.compile-'):
            group = relative[1]
        elif relative == ('build', 'gate', 'gate.compile.command.json'):
            group = 'gate'
        elif len(relative) == 4 and relative[0] == 'controls' and relative[2] == 'objects' and name.startswith(relative[1] + '.compile-'):
            group = 'control'
        else:
            continue
        status_path = p.with_name(name + '.status.json')
        status = json.loads(status_path.read_bytes()) if status_path.is_file() else {}
        started = status.get('process_started'); assert started is None or type(started) is bool
        groups[group].append(dict(command=identity(p), status=identity(status_path) if status_path.is_file() else None,
                                 process_started=started, exit_code=status.get('exit_code')))
    result = dict(compilation_execution_records=groups)
    for group, rows in groups.items():
        result['actual_' + group + '_compilations'] = None if any(r['process_started'] is None for r in rows) else sum(r['process_started'] for r in rows)
    return result
