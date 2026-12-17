#!/usr/bin/env python3
"""Read original shared-VM provider bytes; no binary is entered or loaded."""
from pathlib import Path, PurePosixPath
import ast
import hashlib
import json
import stat
import struct
import zipfile

BASE = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
ARCHIVE = Path('/tmp/heptakernel-8180/original-vm-toolchain-389732-49921522580.zip')
OUT = BASE / 'shared-vm-provider-original-readback-verified'
PREFIX = 'build/shared-vm-native/'
REPO = '/__w/HeptaKernel/HeptaKernel/'


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(0o600)
    assert path.read_bytes() == raw


def main():
    assert __debug__ and not OUT.exists()
    archive_id = identity(ARCHIVE.read_bytes())
    assert archive_id['bytes'] == 24620643
    assert archive_id['sha256'] == '327da6c67c2034448dc99e87ef0f8edc1963dc57f4443239fc59b9321f3eb4ca'
    scalar = (BASE / 'restored-frame-toolchains-49924428696/retained/ext2-syscall-vm-views-compiler/inputs/tests/hia_link_scalar_support.py').read_bytes()
    assert identity(scalar)['git_blob'] == 'def4050e08d9a2b64489d4c39e3739a8f0f7853e'
    nodes = [node for node in ast.parse(scalar).body if isinstance(node, ast.FunctionDef) and node.name == 'elf']
    assert len(nodes) == 1
    scope = {'struct': struct}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<original-pure-ELF-reader>', 'exec'), scope)
    elf = scope['elf']
    OUT.mkdir()
    index, retained = {}, {}
    with zipfile.ZipFile(ARCHIVE) as archive:
        members = archive.infolist()
        assert len(members) == 4626 == len({member.filename for member in members})
        for member in members:
            name = member.filename
            path = PurePosixPath(name)
            mode = member.external_attr >> 16
            assert not path.is_absolute() and '..' not in path.parts and '\\' not in name
            assert not member.is_dir() and not stat.S_ISLNK(mode)
            assert stat.S_IFMT(mode) in (0, stat.S_IFREG) and not member.flag_bits & 1
            raw = archive.read(name)
            index[name] = identity(raw)
            if name.startswith(PREFIX) or name == 'build/shared-vm-build-ci/report.json':
                save(OUT / 'retained' / name, raw)
                retained[name] = index[name]
        report_raw = archive.read(PREFIX + 'report.json')
        assert identity(report_raw)['sha256'] == 'ea23b3c65b6bfb9a75b58a4c65ccae043c8425e9a071290fe26931554e9f968a'
        report = json.loads(report_raw)
        ci_raw = archive.read('build/shared-vm-build-ci/report.json')
        ci = json.loads(ci_raw)
        assert report['status'] == 'COMPILED' and ci['status'] == 'PASS'
        assert report['runtime_qualified'] is False and report['subject_native_calls'] == 0
        assert report['real_privileged_objects_compiled'] is False
        assert ci['source_commit'] == '389732c1c75ce3d6a51278b57dd60268661b1219'
        for name, row in report['artifacts'].items():
            actual = index[PREFIX + name]
            assert actual['bytes'] == row['bytes'] and actual['sha256'] == row['sha256']
        for name, row in report['source_inputs'].items():
            actual = index[PREFIX + 'inputs/' + name.removeprefix(REPO)]
            assert actual['bytes'] == row['bytes'] and actual['sha256'] == row['sha256']
        original90 = json.loads((BASE / 'original-runtime90-symbol-readback.json').read_bytes())
        by_digest = {row['sha256']: row for row in original90['objects']}
        paths = report['provider_object_paths']
        digests = report['provider_object_sha256']
        assert len(paths) == len(digests) == 9
        providers = []
        for path, digest in zip(paths, digests):
            name = path.removeprefix(REPO)
            assert name.startswith(PREFIX + 'providers/') and index[name]['sha256'] == digest
            raw = archive.read(name)
            obj = elf(raw)
            row = {'archive_member': name, 'identity': identity(raw),
                   'text': identity(obj['sections']['.text']['data']),
                   'exports': sorted(name for name, symbol in obj['symbols'].items() if symbol['section'] == 1 and symbol['info'] >> 4 == 1),
                   'imports': sorted(name for name, symbol in obj['symbols'].items() if symbol['section'] == 0),
                   'identical_original90_index': by_digest[digest]['index'] if digest in by_digest else None}
            providers.append(row)
        assert len({row['identity']['sha256'] for row in providers}) == 9
    assert identity(ARCHIVE.read_bytes()) == archive_id
    for name, expected in retained.items():
        assert identity((OUT / 'retained' / name).read_bytes()) == expected
    result = {'schema': 'heptakernel.original-shared-vm-provider-readback.v1', 'status': 'PASS',
              'archive': archive_id, 'all_archive_members_read': len(index),
              'full_archive_index': index, 'retained_members': retained,
              'original_build_report': identity(report_raw), 'original_ci_report': identity(ci_raw),
              'source_commit': ci['source_commit'], 'source_inputs_verified': len(report['source_inputs']),
              'provider_objects': providers, 'standalone_coordinator_selected': False,
              'raw_reports_preserved_without_reserialization': True,
              'binary_execution_count': 0, 'compiler_calls': 0, 'linker_calls': 0,
              'subject_calls': 0, 'runtime_activation': False, 'full_linux_acceptance': 'HOLD'}
    save(OUT / 'readback.json', (json.dumps(result, indent=2, sort_keys=True) + '\n').encode())
    print(json.dumps({'status': 'PASS', 'members': len(index), 'retained': len(retained),
                      'providers': providers, 'readback': identity((OUT / 'readback.json').read_bytes())}))


if __name__ == '__main__':
    main()
