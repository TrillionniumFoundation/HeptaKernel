#!/usr/bin/env python3
"""Archive immutable import-start attempts; execute no subject or compiler."""
from pathlib import Path
import hashlib
import json
import lzma
import os
import stat
import subprocess
import tarfile
import time
import traceback

if not __debug__:
    raise SystemExit('Assertions required')
OUT = Path('/home/qq/heptakernel-import-start-originals-r1-r3-951e7f116f9f')
SPECS = {
    'r1': dict(root='/home/qq/heptakernel-import-start-compact-abb9-951e7f116f9f',
        source='abb9aba42939795edef1c40ddd8d0313c665e1d6', tree='04f4bcfab99211da630dbd4eb64d726454035c21',
        run='run-native-r1', native='build/import-start-compact-native-r1', host=None,
        manifest='/home/qq/heptakernel-import-start-compact-abb9-source-951e7f116f9f.json',
        manifest_sha='6a31b21d6d5a75d3da536b725d9108d8332ed67206f0a655884d00dfdff87e8c',
        driver='/home/qq/heptakernel-import-start-compact-abb9-native-r1-951e7f116f9f.py',
        driver_sha='87087ef0f361ded3227c90f11c9ddba238555e0952a1d1911d5f8b6f825ef37f',
        native_bytes=151278, native_sha='509848bc6759d3ecc7380e12eba5d29f7f9fcdc464d5e5aeef7ddff319fd0528',
        source_count=186),
    'r2': dict(root='/home/qq/heptakernel-import-start-554f-r2-951e7f116f9f',
        source='554f4d422a6a73053266709e293ca5ebbd61c413', tree='5098166b0845df0cb99ec001dc7460f091f98b83',
        run='run-native-host-r2', native='build/import-start-native-r2', host='build/import-start-host-r2',
        manifest='/home/qq/heptakernel-import-start-554f-source-951e7f116f9f.json',
        manifest_sha='8e75b6a78082f9e270ea8099b6d047648640d342d6ecd47c07754e7cb3eba510',
        driver='/home/qq/heptakernel-import-start-554f-native-host-r2-951e7f116f9f.py',
        driver_sha='3d1f3c86f590b8da2977095e5e85d0b32ca1d9db6f008ac8e7321aea43dce1b9',
        native_bytes=148985, native_sha='0b1d2068d352e10ad6b21dbd4df70bfe05b07172da8d61c175e18ebba3dd9cff',
        source_count=192),
    'r3': dict(root='/home/qq/heptakernel-import-start-504b-r3-951e7f116f9f',
        source='504b3ec9ead0dab4409fd79b713c9d28b57a6758', tree='c955a4c235b494cc62aa302c8ccfc5bf25e0d2d7',
        run='run-native-host-r3', native='build/import-start-native-r3', host='build/import-start-host-r3',
        manifest='/home/qq/heptakernel-import-start-504b-source-951e7f116f9f.json',
        manifest_sha='d754c77a4958f467e1d7e5f52c9606d11fd8eff5eb57c9ef3c8a60070374e250',
        driver='/home/qq/heptakernel-import-start-504b-native-host-r3-951e7f116f9f.py',
        driver_sha='cce8693987c1142cbedb85a1daafa0cc3375e8fbee98bb047b43499d43dcbebc',
        native_bytes=148985, native_sha='8e1ccdf354738ed47738b2017faad61cc2d02d056b728254980effcdfbf9fd59',
        source_count=192),
}
REVISED = Path('/home/qq/heptakernel-import-start-revised-saved-r1-951e7f116f9f')
REVISED_DRIVER = Path('/home/qq/heptakernel-import-start-revised-saved-r1-951e7f116f9f.py')
ENV = dict(os.environ, GIT_OPTIONAL_LOCKS='0', PYTHONDONTWRITEBYTECODE='1')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path)
    digest, count = hashlib.sha256(), 0
    with path.open('rb') as stream:
        for raw in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(raw)
            count += len(raw)
    return dict(path=str(path), bytes=count, sha256=digest.hexdigest())


def stamp(path):
    st = path.lstat()
    return [st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns]


def dump(path, value):
    with path.open('x') as stream:
        stream.write(json.dumps(value, indent=2, sort_keys=True) + '\n')


def git(root, *args):
    return subprocess.check_output(['git', *args], cwd=root, env=ENV).decode().strip()


def source_check(spec):
    root = Path(spec['root'])
    assert git(root, 'rev-parse', 'HEAD') == spec['source']
    assert git(root, 'rev-parse', 'HEAD^{tree}') == spec['tree']
    assert git(root, 'status', '--porcelain=v1', '-uno') == ''
    raw = Path(spec['manifest']).read_bytes()
    assert sha(raw) == spec['manifest_sha']
    manifest = json.loads(raw)
    assert manifest['source_commit'] == spec['source'] and manifest['source_tree'] == spec['tree']
    assert len(manifest['files']) == manifest['source_files'] == spec['source_count']
    objects = {}
    for record in subprocess.check_output(['git', 'ls-tree', '-r', '-z', spec['source']], cwd=root, env=ENV).split(b'\0'):
        if record:
            meta, name = record.split(b'\t', 1)
            objects[name.decode()] = meta.decode().split()
    for name, row in manifest['files'].items():
        assert not Path(name).is_absolute() and '..' not in Path(name).parts
        path = root / name
        assert path.is_file() and not path.is_symlink()
        data = path.read_bytes()
        oid = hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()
        assert len(data) == row['bytes'] and sha(data) == row['sha256']
        assert objects[name] == ['100644', 'blob', oid] and oid == row['git_blob']
    assert identity(spec['driver'])['sha256'] == spec['driver_sha']
    return manifest


def add_tree(files, prefix, directory):
    assert directory.is_dir() and not directory.is_symlink(), directory
    for parent, directories, names in os.walk(directory, followlinks=False):
        parent = Path(parent)
        for name in list(directories):
            path = parent / name
            if path.is_symlink():
                files[prefix + '/' + str(path.relative_to(directory))] = path
                directories.remove(name)
        for name in names:
            path = parent / name
            files[prefix + '/' + str(path.relative_to(directory))] = path


def inventory(manifests):
    files = {}
    for label, spec in SPECS.items():
        root = Path(spec['root'])
        for name in manifests[label]['files']:
            files[label + '/source/' + name] = root / name
        files[label + '/orchestration/driver.py'] = Path(spec['driver'])
        files[label + '/orchestration/source-manifest.json'] = Path(spec['manifest'])
        add_tree(files, label + '/run', root / spec['run'])
        add_tree(files, label + '/native', root / spec['native'])
        if spec['host']:
            add_tree(files, label + '/host', root / spec['host'])
    add_tree(files, 'revised-saved-r1/artifacts', REVISED)
    files['revised-saved-r1/driver.py'] = REVISED_DRIVER
    return files


class HashingWriter:
    def __init__(self, stream):
        self.stream, self.digest, self.count = stream, hashlib.sha256(), 0

    def write(self, raw):
        self.digest.update(raw)
        self.count += len(raw)
        return self.stream.write(raw)


def archive(path, names, files, rows):
    with lzma.open(path, 'xb', preset=6) as compressed:
        writer = HashingWriter(compressed)
        with tarfile.open(fileobj=writer, mode='w|', format=tarfile.PAX_FORMAT) as output:
            for name in names:
                source, row = files[name], rows[name]
                assert stamp(source) == row['original_stat'], name
                item = tarfile.TarInfo(name)
                item.uid = item.gid = item.mtime = 0
                item.mode = row['mode']
                if row['kind'] == 'symlink':
                    assert os.readlink(source) == row['target']
                    item.type = tarfile.SYMTYPE
                    item.linkname = row['target']
                    output.addfile(item)
                else:
                    item.size = row['bytes']
                    with source.open('rb') as stream:
                        output.addfile(item, stream)
                assert stamp(source) == row['original_stat'], name
    observed, total = set(), 0
    with tarfile.open(path, 'r|xz') as packed:
        for item in packed:
            assert item.name in names and item.name not in observed
            row = rows[item.name]
            assert item.mode == row['mode'] and item.uid == item.gid == item.mtime == 0
            if row['kind'] == 'symlink':
                assert item.issym() and item.linkname == row['target']
            else:
                assert item.isfile() and item.size == row['bytes']
                digest, count = hashlib.sha256(), 0
                stream = packed.extractfile(item)
                for raw in iter(lambda: stream.read(1024 * 1024), b''):
                    digest.update(raw)
                    count += len(raw)
                assert count == row['bytes'] and digest.hexdigest() == row['sha256'], item.name
                total += count
            observed.add(item.name)
    assert observed == set(names)
    digest, count = hashlib.sha256(), 0
    with lzma.open(path, 'rb') as stream:
        for raw in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(raw)
            count += len(raw)
    assert digest.hexdigest() == writer.digest.hexdigest() and count == writer.count
    return dict(**identity(path), members=len(names), member_bytes=total,
        uncompressed_tar_sha256=digest.hexdigest(), uncompressed_tar_bytes=count,
        all_members_independently_reread=True, member_names=list(names))


def main():
    started = time.monotonic()
    OUT.mkdir(exist_ok=False)
    manifests = {name: source_check(spec) for name, spec in SPECS.items()}
    native_reports, run_reports, host_reports = {}, {}, {}
    for label, spec in SPECS.items():
        root = Path(spec['root'])
        path = root / spec['native'] / 'report.json'
        row = identity(path)
        assert (row['bytes'], row['sha256']) == (spec['native_bytes'], spec['native_sha'])
        native = json.loads(path.read_bytes())
        assert native['status'] == 'COMPILED' and native['native_object_count'] == native['ordinary_export_count'] == 3
        assert native['subject_object_compiles'] == 10 and native['native_gate_calls_with_subject_objects'] == 3
        assert native['original_provider_objects_byte_identical'] is True
        assert native['stack']['fixed_stack_bytes'] == 65536 and native['stack']['all_exports_measured'] is True
        assert {k:v['required_stack_bytes'] for k,v in native['stack']['exports'].items()} == {
            'native_disk_init_import_start':65440, 'native_disk_init_import_prepare':10000, 'ext2_vfs_import':64192}
        native_reports[label] = dict(receipt=row, stack=native['stack'])
        run_path = root / spec['run'] / ('status.json' if label == 'r3' else 'failure.json')
        run_reports[label] = dict(receipt=identity(run_path), value=json.loads(run_path.read_bytes()))
        assert run_reports[label]['value']['status'] == ('PASS' if label == 'r3' else 'FAIL')
        if spec['host']:
            host_path = root / spec['host'] / 'report.json'
            host_reports[label] = dict(receipt=identity(host_path), value=json.loads(host_path.read_bytes()))
    r3 = host_reports['r3']['value']
    assert host_reports['r3']['receipt']['sha256'] == 'ca7b3f76b579e9bd6571f3ae4136b68ceb364942135d98fb73d17c8f98d5a93a'
    assert host_reports['r3']['receipt']['bytes'] == 294090
    assert r3['status'] == 'PASS' and r3['actual_component_attempts'] == 2600 and r3['actual_component_returns'] == 2599
    assert r3['ordinary']['calls'] == 2451 and r3['ordinary']['history_calls'] == 24
    assert r3['controlled'] == dict(calls=124, prepare_calls=100, import_calls=10, high_word_prepare_refusals=40)
    assert r3['protected']['attempted'] == r3['protected']['returned'] == 24
    assert r3['protected']['expected_faults'] == 1
    assert r3['complete_readback']['additional_native_entries'] == 0
    assert run_reports['r3']['value']['independent_host_saved_cli'] == 'PASS'
    r2 = host_reports['r2']['value']
    assert r2['status'] == 'FAIL' and 'request-bit-41' in r2['error']
    r2_counter_path = Path(SPECS['r2']['root']) / SPECS['r2']['host'] / 'counters.json'
    r2_counter = json.loads(r2_counter_path.read_bytes())
    assert r2_counter['attempted'] >= r2_counter['returned'] >= r2_counter['verified'] >= 0
    revised_path = REVISED / 'report.json'
    revised_id = identity(revised_path)
    assert (revised_id['bytes'], revised_id['sha256']) == (196931, '8b5f9696dd3b2ff370e6ab39d3e82009e1f21802a7e8dfd32edddce668731ab3')
    revised = json.loads(revised_path.read_bytes())
    assert revised['status'] == 'PASS' and revised['report_source_inputs_not_rewritten'] is True
    assert revised['native_subject_entries'] == revised['subject_object_compiles'] == revised['new_native_gate_calls'] == revised['guest_boots'] == 0
    assert identity(REVISED_DRIVER)['sha256'] == 'd001050791fdcc26e8508e522181952b14f613fd046ad7c8b5bb25198252682b'
    files = inventory(manifests)
    rows = {}
    for name, path in sorted(files.items()):
        before = stamp(path)
        assert not Path(name).is_absolute() and '..' not in Path(name).parts
        if stat.S_ISLNK(before[2]):
            target = os.readlink(path)
            row = dict(kind='symlink', path=str(path), target=target,
                target_bytes_sha256=sha(os.fsencode(target)))
        else:
            assert stat.S_ISREG(before[2]), path
            row = dict(kind='file', **identity(path))
        assert stamp(path) == before
        rows[name] = dict(row, original_stat=before, mode=stat.S_IMODE(before[2]))
    original_bytes = sum(row.get('bytes', 0) for row in rows.values())
    free = os.statvfs(OUT).f_bavail * os.statvfs(OUT).f_frsize
    assert free >= 2 * original_bytes + len(rows) * 4096 + 67108864
    print(json.dumps(dict(stage='originals-authenticated', files=len(rows), original_bytes=original_bytes,
        sources={k:len(v['files']) for k,v in manifests.items()}, r2_partial_counters=r2_counter,
        r3_subject_attempts=2600, additional_subject_entries=0, user_quota='UNKNOWN'), sort_keys=True), flush=True)
    # Priority is explicitly incomplete for large host payloads; full includes every inventoried file.
    priority = [name for name,row in sorted(rows.items())
        if '/host/' not in name or row.get('bytes',0) <= 131072]
    archives = {}
    archives['priority'] = archive(OUT / 'priority-originals.tar.xz', priority, files, rows)
    print(json.dumps(dict(stage='priority-archive-verified', **{k:v for k,v in archives['priority'].items() if k!='member_names'}), sort_keys=True), flush=True)
    archives['full'] = archive(OUT / 'full-originals.tar.xz', sorted(rows), files, rows)
    assert inventory(manifests) == files
    for name,path in files.items():
        row = rows[name]
        assert stamp(path) == row['original_stat']
        if row['kind'] == 'file':
            assert identity(path) == {key:row[key] for key in ('path','bytes','sha256')}
        else:
            assert os.readlink(path) == row['target']
    assert {name:source_check(spec) for name,spec in SPECS.items()} == manifests
    receipt = dict(schema='heptakernel.import-start-originals-archive.v1', status='PASS',
        attempts=SPECS, original_file_count=len(rows), original_regular_bytes=original_bytes,
        files=rows, archives=archives, source_maps={k:v['files'] for k,v in manifests.items()},
        native_reports=native_reports, host_report_receipts={k:v['receipt'] for k,v in host_reports.items()},
        original_orchestration_receipts={k:v['receipt'] for k,v in run_reports.items()},
        revised_saved_receipt=revised_id, r2_partial_counters=dict(receipt=identity(r2_counter_path), value=r2_counter),
        r1_whole_job='FAILED', r2_whole_job='FAILED', r3_whole_job='PASS',
        r3_actual_subject_attempts=2600, r3_actual_subject_returns=2599, r3_expected_faults=1,
        all_original_files_and_sources_unchanged=True, all_archive_members_independently_reread=True,
        additional_native_entries=0, additional_compiles=0, additional_native_gates=0, additional_guests=0,
        user_quota='UNKNOWN', elapsed_seconds=time.monotonic()-started)
    dump(OUT / 'archive-manifest.json', receipt)
    summary = dict(status='PASS', manifest=identity(OUT/'archive-manifest.json'),
        archives={name:{k:v for k,v in row.items() if k!='member_names'} for name,row in archives.items()},
        original_file_count=len(rows), original_regular_bytes=original_bytes,
        r2_partial_counters=r2_counter, r3_actual_subject_attempts=2600,
        r3_actual_subject_returns=2599, r3_expected_faults=1,
        sources={k:len(v['files']) for k,v in manifests.items()},
        original_sources_and_artifacts_unchanged=True, additional_native_entries=0,
        additional_compiles=0, additional_native_gates=0, additional_guests=0,
        elapsed_seconds=receipt['elapsed_seconds'])
    dump(OUT/'summary.json', summary)
    print(json.dumps(summary, sort_keys=True), flush=True)


if __name__ == '__main__':
    try:
        main()
    except BaseException as error:
        if OUT.is_dir() and not (OUT/'failure.json').exists():
            dump(OUT/'failure.json', dict(status='FAIL', error=repr(error), traceback=traceback.format_exc(),
                additional_native_entries=0, additional_compiles=0, additional_guests=0))
        raise
