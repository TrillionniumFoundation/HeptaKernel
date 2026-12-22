#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned build, immutable image fixtures and guarded directory linearizer calls."""
from __future__ import annotations
import ctypes as C
import io, json, lzma, re, shutil, stat, struct, sys, tarfile
from pathlib import Path, PurePosixPath
if not __debug__ or sys.flags.optimize:
    raise SystemExit('ext2 linear verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import ext2_dir_snapshot_support as snapshot
import author_ext2_dir_linear as author
common = snapshot.common
identity, sha, write_json = common.identity, common.sha, common.write_json
run_logged, elf, abi_records = common.run_logged, common.elf, common.abi_records
EXPORT = 'native_ext2_dir_linear'
SOURCE = ROOT / 'src/ext2_dir_linear.hepta'
ABI = ROOT / 'compatibility/native-ext2-dir-linear-abi.json'
FIXTURE_LOCK = ROOT / 'compatibility/native-ext2-dir-linear-fixture-lock.json'
FIXTURE_ARCHIVE = ROOT / 'tests/fixtures/ext2_dir_linear_images.tar.xz'

def source_paths():
    return sorted(set(snapshot.source_paths()) | {SOURCE, ABI, FIXTURE_LOCK, FIXTURE_ARCHIVE,
        author.SOURCE, Path(author.__file__).resolve(), Path(__file__).resolve(),
        ROOT / 'tests/ext2_dir_linear_reference.py', ROOT / 'tests/test_ext2_dir_linear.py'})

def image_reference():
    lock = json.loads(FIXTURE_LOCK.read_bytes())
    assert lock['schema'] == 'heptakernel.ext2-dir-linear-fixture-lock.v1'
    raw = FIXTURE_ARCHIVE.read_bytes()
    assert len(raw) == lock['archive']['bytes'] and sha(raw) == lock['archive']['sha256']
    assert lock['archive_path'] == str(FIXTURE_ARCHIVE.relative_to(ROOT))
    contents = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:xz') as archive:
        members = archive.getmembers()
        assert len(members) == lock['members'] == 8 and len({m.name for m in members}) == 8
        for member in members:
            path = PurePosixPath(member.name)
            assert member.isfile() and not member.issym() and not member.islnk()
            assert not path.is_absolute() and '..' not in path.parts
        manifest_raw = archive.extractfile('manifest.json').read()
        assert len(manifest_raw) == lock['manifest']['bytes'] and sha(manifest_raw) == lock['manifest']['sha256']
        manifest = json.loads(manifest_raw)
        assert manifest['schema'] == 'heptakernel.ext2-dir-linear-existing-images.v1'
        assert manifest['status'] == 'PASS' and manifest['full_images'] == 3
        assert manifest['original_reference_archive_unchanged'] is True
        expected = {row['path']: row for row in manifest['files']}
        assert len(expected) == len(manifest['files']) == 7
        assert {m.name for m in members} == set(expected) | {'manifest.json'}
        for member in members:
            if member.name == 'manifest.json':
                assert stat.S_IMODE(member.mode) == 0o644
                continue
            data = archive.extractfile(member).read(); row = expected[member.name]
            assert len(data) == member.size == row['bytes'] and sha(data) == row['sha256']
            assert stat.S_IMODE(member.mode) == row['mode']
            contents[member.name] = data
    reference = contents['reference-evidence.tar.xz']
    assert reference == snapshot.FIXTURE_ARCHIVE.read_bytes()
    fixtures, downstream = snapshot.fixture_reference()
    images = {}
    with tarfile.open(fileobj=io.BytesIO(reference), mode='r:xz') as archive:
        for block in (1024, 2048, 4096):
            data = contents[str(block) + '/filesystem.ext2']
            receipt_raw = contents[str(block) + '/image-identity.json']
            receipt = json.loads(receipt_raw)
            assert len(data) == receipt['bytes'] == 8388608 and sha(data) == receipt['sha256']
            assert receipt_raw == archive.extractfile('payload/' + str(block) + '/image-identity.json').read()
            assert data[1024:2048] == archive.extractfile('payload/' + str(block) + '/superblock.bin').read()
            images[block] = data
        for fixture in fixtures:
            block = fixture['metadata']['block_bytes']
            tag = 'root' if fixture['metadata']['directory'] == '/' else 'lost-found'
            stat_raw = archive.extractfile('payload/commands/' + str(block) + '-' + tag + '-stat/stdout').read()
            found = re.findall(rb'^Inode: (\d+)\s+Type: directory\s', stat_raw, re.M)
            assert len(found) == 1
            fixture['inode'] = int(found[0]); fixture['image'] = images[block]
            fixture['inode_stat_sha256'] = sha(stat_raw)
    return fixtures, dict(archive=identity(FIXTURE_ARCHIVE), manifest_sha256=sha(manifest_raw),
        archive_members_rechecked=8, full_images=3, full_images_read_in_memory=True,
        uncompressed_images_written_to_disk=False, downstream=downstream)

def check_contract():
    contract = json.loads(ABI.read_bytes())
    assert contract['schema'] == 'heptakernel.native-ext2-dir-linear-abi.v1'
    assert contract['export'] == EXPORT and contract['effect_mask'] == 14 and contract['metadata_contract'] == 1
    assert contract['parameters'] == ['image:readbuf', 'request:readbuf', 'output:mutbuf']
    assert contract['request']['exact_bytes'] == 8 and contract['directory']['bytes_max'] == 1048576
    assert contract['image']['block_bytes'] == [1024, 2048, 4096]
    assert not contract['default_runtime_integrated'] and contract['full_linux_acceptance'] == 'HOLD'
    expected, authorship = author.build(author.SOURCE.read_bytes())
    assert expected == SOURCE.read_bytes()
    assert contract['image']['source_bytes'] == author.BASE_BYTES
    assert contract['image']['source_sha256'] == author.BASE_SHA256
    _, fixtures = image_reference()
    return dict(abi=identity(ABI), authorship=authorship, fixture_lock=identity(FIXTURE_LOCK),
                image_reference=fixtures, snapshot_contract=snapshot.check_contract())

class BufferStore:
    """Full original buffers, compressed once per raw content identity."""
    def __init__(self, output):
        self.output = Path(output).resolve()
        self.directory = self.output / 'buffers'
        self.directory.mkdir(parents=True, exist_ok=True)
    def put(self, raw):
        assert isinstance(raw, bytes)
        digest = sha(raw); path = self.directory / (digest + '.xz')
        if path.exists():
            compressed = path.read_bytes()
            assert lzma.decompress(compressed) == raw
        else:
            compressed = lzma.compress(raw, preset=3)
            temporary = path.with_suffix('.xz.new'); temporary.write_bytes(compressed)
            assert lzma.decompress(temporary.read_bytes()) == raw
            temporary.replace(path)
        return dict(bytes=len(raw), sha256=digest, file='buffers/' + path.name,
                    compressed_bytes=len(compressed), compressed_sha256=sha(compressed))
    def get(self, row):
        assert row['file'] == 'buffers/' + row['sha256'] + '.xz'
        assert len(row['sha256']) == 64 and all(c in '0123456789abcdef' for c in row['sha256'])
        path = self.output / row['file']; assert path.is_file() and not path.is_symlink()
        compressed = path.read_bytes()
        assert len(compressed) == row['compressed_bytes'] and sha(compressed) == row['compressed_sha256']
        raw = lzma.decompress(compressed)
        assert len(raw) == row['bytes'] and sha(raw) == row['sha256']
        return raw

def observe(function, first, request, before, expected, activity, kind, *, request_readonly):
    views = []
    try:
        for raw, readonly, salt in ((first, True, 137), (request, request_readonly, 151), (before, False, 173)):
            views.append(common.GuardedView(raw, readonly=readonly, salt=salt, guard_end=True))
        arguments = [value for view in views for value in (view.address, view.length)]
        activity[kind + '_call_attempts'] += 1
        result = int(function(*arguments))
        activity[kind + '_calls_completed'] += 1
        after = [C.string_at(view.address, view.length) for view in views]
        memory = [view.check(raw) for view, raw in zip(views, after)]
        for row in memory:
            row.pop('payload_hex')
        return dict(actual_return=result, request_after=after[1], output_after=after[2],
            input_unchanged=after[0] == first, request_unchanged=after[1] == request,
            whole_buffer_oracle_matches=(result == expected[0] and after == [first, expected[1], expected[2]]),
            guarded_memory=memory)
    finally:
        for view in views:
            view.close()

def compile_twice(compiler, output, source, name):
    output.mkdir(parents=True, exist_ok=False)
    path = output / (name + '.hepta'); path.write_bytes(source)
    raws = [run_logged(output, name + '.compile-' + str(i), [compiler],
                       stdin=source, env={'PATH': ''}) for i in range(2)]
    assert raws[0] == raws[1] and raws[0].startswith(b'\x7fELF')
    obj = output / (name + '.o'); obj.write_bytes(raws[0])
    records = abi_records(obj); assert len(records) == 1
    row = records[0]
    assert row['kind'] == 2 and row['name'] == EXPORT and row['parameters'] == [6, 6, 7]
    assert row['result'] == 1 and row['effects'] == 14 and row['register_words'] == 6
    assert row['calls'] == 0 and row['contract'] == 1
    parsed = elf(raws[0])
    assert all(r['size'] == 0 for n, r in parsed['sections'].items() if n.startswith('.rel'))
    assert {n for n, r in parsed['symbols'].items() if r['info'] == 18 and r['section'] == 1} == {EXPORT}
    return dict(source=identity(path), object=identity(obj), compiler=identity(compiler), export=EXPORT,
        identical_real_compilations=2, abi=records,
        commands=[identity(output / (name + '.compile-' + str(i) + '.command.json')) for i in range(2)],
        statuses=[identity(output / (name + '.compile-' + str(i) + '.status.json')) for i in range(2)],
        outputs=[identity(output / (name + '.compile-' + str(i) + '.stdout')) for i in range(2)],
        text_bytes=len(parsed['sections']['.text']['data']), text_sha256=sha(parsed['sections']['.text']['data']))

def verify_compiled(compiled, source, export=EXPORT, parameters=(6, 6, 7)):
    snapshot.verify_compiled(compiled, source)
    records = abi_records(compiled['object']['path']); assert len(records) == 1
    row = records[0]
    assert row['kind'] == 2 and row['name'] == export and row['parameters'] == list(parameters)
    assert row['result'] == 1 and row['effects'] == 14 and row['register_words'] == 6
    assert row['calls'] == 0 and row['contract'] == 1
    assert compiled['export'] == export

def modules():
    return [('linear', SOURCE, EXPORT, [6, 6, 7]),
            ('snapshot', snapshot.SOURCE, snapshot.EXPORT, [6, 7, 7]),
            ('emitter', common.SOURCE, common.EXPORT, [6, 7, 7])]

def build(core, views, output, activity):
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-ext2-dir-linear-build.v1', status='BUILDING',
        output=str(output), actual_guest_executions=0, default_runtime_integrated=False, full_linux_acceptance='HOLD')
    try:
        report['contract'] = check_contract()
        report['sources'] = {str(p): identity(p) for p in source_paths()}
        report['toolchains'] = common.qualify(core, views)
        report['host_tools'] = {n: identity(Path(shutil.which(n)).resolve()) for n in ('ld', 'nm')}
        report['python'] = dict(executable=identity(sys.executable), version=sys.version)
        for path in source_paths():
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(path.read_bytes())
        compiler = Path(views).resolve() / 'compiler-rebuilt-2'
        for name, source, exported, parameters in modules():
            if name == 'linear':
                compiled = compile_twice(compiler, output / name, source.read_bytes(), name)
            else:
                compiled = snapshot.compile_twice(compiler, output / name, source.read_bytes(), name, exported)
            report[name + '_compiled'] = compiled
        gate_library, gate, gate_report = common.make_gate(Path(core).resolve(), output / 'gate')
        report['gate'] = gate_report
        handles = dict(gate=(gate_library, gate))
        for name, source, exported, parameters in modules():
            library, function, linked = snapshot.admit_link(gate, report[name + '_compiled'], output / (name + '-admission'), activity)
            report[name + '_linked'] = linked; handles[name] = (library, function)
        report['status'] = 'COMPILED'; verify_build(report)
        return report, handles
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        write_json(output / 'build-report.json', report)

def verify_build(report):
    assert report['schema'] == 'heptakernel.native-ext2-dir-linear-build.v1' and report['status'] == 'COMPILED'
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
    for name, source, exported, parameters in modules():
        compiled, linked = report[name + '_compiled'], report[name + '_linked']
        assert compiled['compiler'] == tools['views_binary']
        verify_compiled(compiled, source.read_bytes(), exported, parameters)
        for field in ('shared', 'bundle', 'gate_output', 'gate_workspace'):
            assert identity(linked[field]['path']) == linked[field]
        assert Path(linked['bundle']['path']).read_bytes() == common.bundle([Path(compiled['object']['path']).read_bytes()])
        assert Path(linked['gate_output']['path']).read_bytes()[:40] == b'HIALVO01' + struct.pack('<QQQQ', 1, 1, 0, 0)
    assert report['gate']['source'] == identity(common.GATE_SOURCE)
    for field in ('object', 'shared'):
        assert identity(report['gate'][field]['path']) == report['gate'][field]

def compilation_counts(output):
    groups = {k: [] for k in ('linear', 'snapshot', 'emitter', 'control', 'gate')}
    for path in sorted(Path(output).rglob('*.command.json')):
        relative = path.relative_to(output).parts; name = path.name.removesuffix('.command.json')
        if len(relative) == 3 and relative[0] == 'build' and relative[1] in ('linear', 'snapshot', 'emitter') and name.startswith(relative[1] + '.compile-'):
            group = relative[1]
        elif relative == ('build', 'gate', 'gate.compile.command.json'):
            group = 'gate'
        elif len(relative) == 4 and relative[0] == 'controls' and relative[2] == 'objects' and name.startswith(relative[1] + '.compile-'):
            group = 'control'
        else:
            continue
        status_path = path.with_name(name + '.status.json')
        status = json.loads(status_path.read_bytes()) if status_path.is_file() else {}
        started = status.get('process_started'); assert started is None or type(started) is bool
        groups[group].append(dict(command=identity(path), status=identity(status_path) if status_path.is_file() else None,
                                 process_started=started, exit_code=status.get('exit_code')))
    result = dict(compilation_execution_records=groups)
    for group, rows in groups.items():
        result['actual_' + group + '_compilations'] = None if any(r['process_started'] is None for r in rows) else sum(r['process_started'] for r in rows)
    return result
