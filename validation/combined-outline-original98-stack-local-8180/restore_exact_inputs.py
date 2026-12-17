#!/usr/bin/env python3
"""Restore fixed original stack inputs as data; execute no candidate or tool."""
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import tarfile
import zipfile

BASE = Path('/workspace/scratch/8180d1087e74')
TASK = BASE / 'stack-local-work'
SOURCE = TASK / 'sources'
INPUT = TASK / 'inputs'
INSPECTION = Path('/__w/_temp/heptakernel-combined-outline-original98-inspector/run/inspection')
ZIP = BASE / 'inspector-work/original-artifact.zip'
os.umask(0o077)

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def checked(path, expected):
    assert path.is_file() and not path.is_symlink(), str(path)
    raw = path.read_bytes()
    assert identity(raw) == expected, str(path)
    return raw

def safe(name):
    p = PurePosixPath(name)
    assert name and not p.is_absolute() and '..' not in p.parts and '\\' not in name and '\0' not in name
    assert p.as_posix() == name and name != '.'
    return p

def save(path, raw):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open('xb') as f:
        f.write(raw)
    path.chmod(0o600)
    assert path.read_bytes() == raw

config_raw = (BASE / 'stack-work/config.json').read_bytes()
assert identity(config_raw)['git_blob'] == 'd1df13da2fe1d640208764c62c11e4a2af45f7a8'
config = json.loads(config_raw)
table_raw = (SOURCE / 'original-input-table.json').read_bytes()
assert identity(table_raw)['git_blob'] == 'b82a0e684cf92b8e758282115d496cd9e3071f8d'
table = json.loads(table_raw)
custody_raw = (SOURCE / 'root-original-data-custody.json').read_bytes()
assert identity(custody_raw)['git_blob'] == 'f1e274ed7bf3996f79d2ee6247865612ba5e6bf5'
custody = json.loads(custody_raw)
assert not INPUT.exists() and not INSPECTION.exists(), 'fresh separate input trees required'
groups = {name: {} for name in table['role_groups']}
transports = []
for spec in config['graph_transports']:
    encoded = checked(SOURCE / (spec['label'] + '.tar.gz.b64'), spec['canonical_base64']['identity'])
    assert encoded.endswith(b'\n') and b'\n' not in encoded[:-1]
    packed = base64.b64decode(encoded[:-1], validate=True)
    assert base64.b64encode(packed) + b'\n' == encoded
    assert identity(packed) == spec['compressed']
    unpacked = gzip.decompress(packed)
    assert identity(unpacked) == spec['decompressed']
    rows = []
    with tarfile.open(fileobj=io.BytesIO(unpacked), mode='r:') as archive:
        members = archive.getmembers()
        assert len(members) == spec['regular_member_count']
        for member in members:
            assert member.isfile() and not member.pax_headers and not member.sparse and member.mode == 0o600
            assert member.name.startswith('graph/')
            name = member.name[len('graph/'):]
            safe(name)
            assert name not in groups['LINK_DIRECTORY']
            raw = archive.extractfile(member).read()
            assert len(raw) == member.size
            groups['LINK_DIRECTORY'][name] = raw
            rows.append({'path': name, 'mode': member.mode, **identity(raw)})
        end = max(m.offset_data + ((m.size + 511) // 512) * 512 for m in members)
        assert len(unpacked) - end >= 1024 and not any(unpacked[end:])
    assert sum(row['bytes'] for row in rows) == spec['regular_member_bytes']
    transports.append({'label': spec['label'], 'canonical_base64': identity(encoded),
                       'compressed': identity(packed), 'decompressed': identity(unpacked), 'members': rows})

for name, source_path in config['review_source_paths'].items():
    raw = checked(SOURCE / name, config['fixed_sources'][source_path])
    groups['REVIEW_INPUT_ROOT'][name] = raw

zip_raw = checked(ZIP, custody['original_ZIP'])
prefix = '__w/_temp/heptakernel-combined-outline-original98-inspector/'
with zipfile.ZipFile(io.BytesIO(zip_raw)) as archive:
    for name, row in custody['all_eight_original_inspection_files'].items():
        safe(name)
        raw = archive.read(prefix + 'run/inspection/' + name)
        assert identity(raw) == {k: row[k] for k in ('bytes', 'sha256', 'git_blob')}
        groups['EXACT_RECORDED_INSPECTION_DIRECTORY'][name] = raw
    packed = archive.read(prefix + 'evidence.tar.gz')
    manifest = archive.read(prefix + 'archive-manifest.json')
    assert identity(packed) == custody['original_archive']
    assert identity(manifest) == custody['original_manifest']
    save(BASE / 'inspector-work/original/evidence.tar.gz', packed)
    save(BASE / 'inspector-work/original/archive-manifest.json', manifest)

roles = table['required_input_roles']
assert len(roles) == 126 and sum(map(len, groups.values())) == 126
roots = {'LINK_DIRECTORY': INPUT / 'link', 'REVIEW_INPUT_ROOT': INPUT / 'original-inputs',
         'EXACT_RECORDED_INSPECTION_DIRECTORY': INSPECTION}
for name, group in groups.items():
    expected = {r['path'] for r in roles if r['relative_to'] == name}
    assert set(group) == expected and len(group) == table['role_groups'][name]['files']
    assert sum(map(len, group.values())) == table['role_groups'][name]['bytes']
receipts = []
for role in roles:
    name, group = role['path'], role['relative_to']
    raw = groups[group][name]
    assert identity(raw) == role['identity'] and role['mode'] == 0o600
    path = roots[group] / safe(name)
    save(path, raw)
    assert path.stat().st_mode & 0o777 == role['mode']
    receipts.append({'role': role['role'], 'path': str(path), 'mode': role['mode'], **identity(raw)})
for name, root in roots.items():
    found = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
    assert found == set(groups[name]) and not any(p.is_symlink() for p in root.rglob('*'))
assert checked(ZIP, custody['original_ZIP']) == zip_raw
report = {'schema': 'heptakernel.original98-local-exact-input-restoration.v1',
          'status': 'EXACT126_ORIGINAL_INPUT_BYTES_AND_MODES_RESTORED',
          'table': identity(table_raw), 'config': identity(config_raw),
          'prior_complete_inspector_custody': identity(custody_raw), 'original_ZIP': identity(zip_raw),
          'complete_original_gzip_copy': identity(packed), 'original_manifest_copy': identity(manifest),
          'graph_transports': transports, 'roles': receipts, 'input_file_count': len(receipts),
          'input_payload_bytes': sum(r['bytes'] for r in receipts),
          'exact_original_inspection_directory': str(INSPECTION),
          'new_calls': {'HIA': 0, 'compiler': 0, 'linker': 0, 'objdump': 0, 'Analyzer': 0},
          'new_ZIP_CRC_scope': 'Selected eight original inspection files plus original gzip and manifest; prior complete58-file custody retained.',
          'all_original_files_reread_after_restore': True,
          'GitHub_CI_result': None}
for row in receipts:
    checked(Path(row['path']), {k: row[k] for k in ('bytes', 'sha256', 'git_blob')})
out = json.dumps(report, sort_keys=True, indent=2).encode() + b'\n'
save(TASK / 'input-restoration.json', out)
print(json.dumps({'status': report['status'], 'inputs': len(receipts),
                  'input_bytes': report['input_payload_bytes'], 'receipt': identity(out)}, sort_keys=True))
