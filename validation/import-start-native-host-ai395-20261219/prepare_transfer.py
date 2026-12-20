#!/usr/bin/env python3
"""Add all original JSON reports/journals to a small read-only transfer package."""
from pathlib import Path
import hashlib
import json
import lzma
import os
import runpy

assert __debug__
BASE = Path('/home/qq/heptakernel-import-start-originals-r1-r3-951e7f116f9f')
OUT = Path('/home/qq/heptakernel-import-start-originals-transfer-r1-951e7f116f9f')
COLLECTOR = Path('/home/qq/heptakernel-import-start-originals-r1-r3-951e7f116f9f.py')
MANIFEST = BASE / 'archive-manifest.json'
assert hashlib.sha256(COLLECTOR.read_bytes()).hexdigest() == 'afbfc44b8d9b5c1cd5430e2fcd3ee420ec001f30477e74a37d55b0ee72ee9f72'
original_raw = MANIFEST.read_bytes()
assert len(original_raw) == 1774522
assert hashlib.sha256(original_raw).hexdigest() == 'a68f107d6f49fa5a3452a3d218668cec6c5d4a052317688148c631bc87413f41'
helper = runpy.run_path(str(COLLECTOR), run_name='archive_helpers_only')
original = json.loads(original_raw)
assert original['status'] == 'PASS' and original['original_file_count'] == 2633
assert original['all_archive_members_independently_reread'] is True
rows = original['files']
files = {name:Path(row['path']) for name,row in rows.items()}
names = sorted(name for name,row in rows.items()
    if '/host/' not in name or row.get('bytes',0) <= 131072 or name.endswith(('.json','.jsonl')))
assert 'r3/host/report.json' in names and 'r2/host/report.json' in names
assert 'r3/host/journal.jsonl' in names and 'r2/host/journal.jsonl' in names
for name in names:
    row, path = rows[name], files[name]
    assert helper['stamp'](path) == row['original_stat']
    if row['kind'] == 'file':
        assert helper['identity'](path) == {k:row[k] for k in ('path','bytes','sha256')}
    else:
        assert os.readlink(path) == row['target']
OUT.mkdir(exist_ok=False)
new_archive = helper['archive'](OUT/'priority-with-reports.tar.xz', names, files, rows)
for name in names:
    row, path = rows[name], files[name]
    assert helper['stamp'](path) == row['original_stat']
    if row['kind'] == 'file':
        assert helper['identity'](path) == {k:row[k] for k in ('path','bytes','sha256')}
    else:
        assert os.readlink(path) == row['target']
assert MANIFEST.read_bytes() == original_raw
transfer = dict(original, original_archive_manifest=helper['identity'](MANIFEST),
    transfer_archive=new_archive, transfer_scope='All sources/native/run plus all JSON host reports and complete phase journals; larger binary host payloads remain in full archive',
    omitted_from_transfer={name:row for name,row in rows.items() if name not in names},
    transfer_collector=helper['identity'](COLLECTOR), transfer_preparer=helper['identity'](Path(__file__)),
    additional_transfer_native_entries=0, additional_transfer_compiles=0, additional_transfer_guests=0)
raw = (json.dumps(transfer,indent=2,sort_keys=True)+'\n').encode()
(OUT/'transfer-manifest.json').write_bytes(raw)
packed = lzma.compress(raw, preset=6)
(OUT/'transfer-manifest.json.xz').write_bytes(packed)
assert lzma.decompress((OUT/'transfer-manifest.json.xz').read_bytes()) == raw
summary = dict(status='PASS', archive={k:v for k,v in new_archive.items() if k!='member_names'},
    manifest=helper['identity'](OUT/'transfer-manifest.json'),
    compressed_manifest=helper['identity'](OUT/'transfer-manifest.json.xz'),
    omitted_large_host_files=len(transfer['omitted_from_transfer']), all_original_reports_included=True,
    original_source_and_artifact_bytes_preserved=True, new_native_entries=0,new_compiles=0,new_guests=0)
helper['dump'](OUT/'summary.json', summary)
print(json.dumps(summary,sort_keys=True),flush=True)
