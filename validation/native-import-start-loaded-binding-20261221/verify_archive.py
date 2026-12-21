#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify retained observer evidence without executing any archived artifact."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Evidence verification requires assertions')
root = Path(__file__).resolve().parent
report = json.loads((root / 'report.json').read_bytes())
manifest = json.loads((root / 'artifact-manifest.json').read_bytes())
equivalence = json.loads((root / 'source-equivalence.json').read_bytes())
raw = (root / report['archive']['file']).read_bytes()
assert len(raw) == report['archive']['bytes']
assert hashlib.sha256(raw).hexdigest() == report['archive']['sha256']
contents = {}
with tarfile.open(root / report['archive']['file'], 'r:gz') as archive:
    members = archive.getmembers()
    assert len(members) == len({row.name for row in members}) == len(manifest) == report['archive']['files'] == 51
    assert {row.name for row in members} == set(manifest)
    for row in members:
        assert row.isfile() and not Path(row.name).is_absolute() and '..' not in Path(row.name).parts
        data = archive.extractfile(row).read()
        assert manifest[row.name] == dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        contents[row.name] = data

qualification = json.loads(contents[report['qualification_report']])
bootstrap = json.loads(contents['qualification/bootstrap/report.json'])
assert qualification['status'] == bootstrap['status'] == report['status'] == 'PASS'
assert qualification['controlled_symbol_provider_fixture'] is report['controlled_symbol_provider_fixture'] is True
assert qualification['real_native_objects_linked'] == report['real_native_objects_linked'] == 0
assert qualification['native_inventory_qualified'] is report['native_inventory_qualified'] is False
for field in ('native_executions', 'guest_executions', 'changed_image_executions'):
    assert qualification[field] == bootstrap[field] == report[field] == 0
assert qualification['runtime_qualified'] is bootstrap['runtime_qualified'] is report['runtime_qualified'] is False
assert qualification['changed_images_created'] == 0
assert qualification['binding']['status'] == 'BOUND'
assert qualification['binding']['native_inventory_receipt_consumed'] is False
assert qualification['binding']['native_coupling'] is None
assert qualification['binding']['complete_runtime_stack_proofs_required'] is True
assert qualification['complete_bootstrap_relocations_bound'] == report['complete_bootstrap_relocations_bound'] == 391
assert len(qualification['binding']['bootstrap']['relocations']) == 391
assert qualification['observed_assembly_call_sites'] == report['assembly_call_sites'] == 24
assert len(qualification['binding']['bootstrap']['assembly_calls']) == 24
assert qualification['binding']['transport']['root_bytes'] == report['root_bytes'] == [4194304, 619, 9024]

for name, current, count in (('observer_refusal_controls', qualification, 15),
                             ('bootstrap_refusal_controls', bootstrap, 7)):
    assert current['rejected_controls'] == len(current['controls']) == report[name] == count
    assert len({row['name'] for row in current['controls']}) == count
    assert all(row['status'] == 'REJECT' and row['executed'] is False for row in current['controls'])

assert equivalence['status'] == 'PASS' and equivalence['all_qualified_inputs_equal_commit_blobs'] is True
assert equivalence['implementation_commit'] == report['implementation_commit']
assert len(equivalence['inputs']) == equivalence['source_inputs'] == report['source_inputs'] == 18
equivalent = {row['path']: row for row in equivalence['inputs']}
assert set(equivalent) == set(qualification['source_inputs'])
for name, receipt in qualification['source_inputs'].items():
    expected = {key: receipt[key] for key in ('bytes', 'sha256')}
    assert manifest['qualification/inputs/' + name] == expected
    assert {key: equivalent[name][key] for key in ('bytes', 'sha256')} == expected
assert len(bootstrap['source_inputs']) == 13
for name, receipt in bootstrap['source_inputs'].items():
    assert manifest['qualification/bootstrap/inputs/' + name] == {
        key: receipt[key] for key in ('bytes', 'sha256')}
assert bootstrap['complete_frozen_source_bytes_rechecked'] is True
assert bootstrap['assembled_source_hashes_match_derivation'] is True
assert manifest['qualification/bootstrap/original.S']['sha256'] == bootstrap['derivation']['original_sha256']
assert manifest['qualification/bootstrap/candidate.S']['sha256'] == bootstrap['derivation']['derived_sha256']

# Every artifact identity within the original qualification output is checked.
# Environment tool identities remain recorded observations; their binaries are
# deliberately not represented as archived executable artifacts.
output = Path(qualification['output'])
checked_identities = 0
def visit(value):
    global checked_identities
    if isinstance(value, dict):
        if {'path', 'bytes', 'sha256'} <= set(value):
            path = Path(value['path'])
            if path.is_relative_to(output):
                name = 'qualification/' + str(path.relative_to(output))
                assert manifest[name] == {key: value[key] for key in ('bytes', 'sha256')}
                checked_identities += 1
        for child in value.values():
            visit(child)
    elif isinstance(value, list):
        for child in value:
            visit(child)
visit(qualification)
visit(bootstrap)
assert len(qualification['commands']) == 3 and len(bootstrap['commands']) == 2
assert all(row['returncode'] == 0 for row in qualification['commands'] + bootstrap['commands'])
for name, bits, machine in (('fixture.elf', 2, 62), ('fixture32.elf', 1, 3)):
    raw = contents['qualification/' + name]
    assert raw[:6] == b'\x7fELF' + bytes((bits, 1))
    assert struct.unpack_from('<HH', raw, 16) == (2, machine)
for name in ('original.o', 'candidate.o'):
    raw = contents['qualification/bootstrap/' + name]
    assert raw[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<HH', raw, 16) == (1, 62)
print(json.dumps(dict(status='PASS', verified_files=len(manifest), source_inputs=18,
    checked_artifact_identities=checked_identities, observer_refusal_controls=15,
    bootstrap_refusal_controls=7, artifact_executions=0, runtime_qualified=False), sort_keys=True))
