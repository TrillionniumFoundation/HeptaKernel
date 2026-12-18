#!/usr/bin/env python3
"""Recover a transferred manifest from its prefix and retained original reports.

No source or native file is executed. The output is accepted only if it matches
the complete length and SHA-256 recorded by the original remote transaction.
This is a byte reconstruction, not a fresh remote input-verification run.
"""
from pathlib import Path
import argparse
from collections import defaultdict
import hashlib
import json
import lzma

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--evidence', type=Path, default=Path(__file__).resolve().parent)
parser.add_argument('--output', type=Path, required=True)
args = parser.parse_args()
EVIDENCE = args.evidence.resolve()
HERE = args.output.resolve()
HERE.mkdir(parents=True, exist_ok=False)
ROOT = Path('/home/qq/heptakernel-hia-8fc1-20261218/HeptaKernel-descriptor-start-qualified')
BASE = ROOT.parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def local_json(name):
    return json.loads((EVIDENCE / name).read_bytes())


compressed = (EVIDENCE / 'qualification-report.json.xz').read_bytes()
assert sha(compressed) == '3ad573168b31ba41c21fc531e8fde6c7d95f6d0dc743422aa3f1176f84f09d38'
canonical = lzma.decompress(compressed)
assert len(canonical) == 51111535 and sha(canonical) == 'e661e06a9a75de54396ffc55d624bb1a4f9999bac9c32557387a17ab43a5a222'
ci = json.loads(canonical)
diagnostic_raw = (EVIDENCE / 'compiler-role-diagnostic.json').read_bytes()
assert sha(diagnostic_raw) == '3095a0c376556befb886ef5d2e7515b9e57e01974fb8c69db177f91946c29241'
d = json.loads(diagnostic_raw)
transaction = local_json('independent-reaggregation-transaction.json')
inventory_log = local_json('input-inventory.log')
prefix = lzma.decompress((EVIDENCE / 'input-manifest-prefix.bin.xz').read_bytes())
assert len(prefix) == 262144
assert sha(prefix) == '3d70d9805f7b333577463b9b154368796b885d7fc9f25ee1216490adc98c2a08'
prefix_text = prefix.decode()
position = prefix_text.index('"inputs": [') + len('"inputs": [')
decoder = json.JSONDecoder()
prefix_rows = []
while True:
    while position < len(prefix_text) and prefix_text[position] in ' \t\r\n,':
        position += 1
    try:
        value, end = decoder.raw_decode(prefix_text, position)
    except json.JSONDecodeError:
        break
    assert set(value) == {'identity', 'roles'}
    prefix_rows.append(value)
    position = end
assert len(prefix_rows) == 550

known = defaultdict(set)


def collect(value):
    if isinstance(value, dict):
        if {'path', 'bytes', 'sha256'} <= set(value) and isinstance(value['path'], str) and type(value['bytes']) is int:
            known[value['path']].add((value['bytes'], value['sha256']))
        for nested in value.values():
            collect(nested)
    elif isinstance(value, list):
        for nested in value:
            collect(nested)


collect(ci)
collect(d)
collect(prefix_rows)
inputs = {}


def add(receipt, role):
    assert set(receipt) == {'path', 'bytes', 'sha256'}
    path = receipt['path']
    assert (receipt['bytes'], receipt['sha256']) in known[path], (path, role)
    if path in inputs:
        assert inputs[path]['identity'] == receipt
        inputs[path]['roles'].append(role)
    else:
        inputs[path] = dict(identity=receipt, roles=[role])


diagnostic_identity = dict(path=str(BASE / 'setup/runtime95-role-and-aggregation-input-diagnostic-v2.json'),
                           bytes=len(diagnostic_raw), sha256=sha(diagnostic_raw))
collect(diagnostic_identity)
add(diagnostic_identity, 'compiler-role-diagnostic')
for key in ('runtime', 'checker', 'workflow', 'expected_counts', 'original_campaign', 'environment',
            'released_bootstrap', 'irq_release_lock', 'irq_qualification_report'):
    add(d[key], key)
for role, row in d['role_mapping'].items():
    add(row['identity'], 'compiler:' + role)

native_receipts = dict(
    preserved_paging_activate_runtime_report=ci['preserved_paging_activate_runtime_report'],
    descriptor_start_report=ci['reports']['host']['report']['native_report'],
    paging_activate_report=ci['reports']['paging-activate-binding']['report']['native_report'],
    activation_start_report=ci['reports']['activation-binding']['report']['native_report'],
    stop_start_report=ci['reports']['stop-binding']['report']['native_report'])
for key, receipt in native_receipts.items():
    add(receipt, 'native:' + key)

variants = ci['reports']['cr3-refusal']['report']['variants']
inventories = [image['native'] for value in variants.values()
               for image in value['executable']['executable_binding']['images']]
objects = inventories[0]
assert len(objects) == 95
ordered_objects = [(row['path'], row['object_sha256']) for row in objects]
assert all([(row['path'], row['object_sha256']) for row in rows] == ordered_objects for rows in inventories)
for index, (path, digest) in enumerate(ordered_objects):
    matches = [(size, value) for size, value in known[path] if value == digest]
    assert len(matches) == 1, path
    add(dict(path=path, bytes=matches[0][0], sha256=digest), 'native-object:' + str(index))

# The original four stack proofs retain the two complete original image identities.
for key in ('linked', 'image'):
    add(ci['stacks']['boot']['images'][key], 'executable:' + key)

captured = {}
for row in prefix_rows:
    for role in row['roles']:
        if role.startswith('captured-source:'):
            relative = role.removeprefix('captured-source:')
            assert relative not in captured
            captured[relative] = row['identity']
assert len(captured) == 483
for relative, captured_identity in sorted(captured.items()):
    original = {**captured_identity, 'path': str(ROOT / relative)}
    # Retained source copies and original sources are asserted byte-identical
    # by the original input inventory; authenticate against the independent
    # original-source receipts retained by the canonical campaigns as well.
    assert (original['bytes'], original['sha256']) in known[original['path']], relative
    add(original, 'source:' + relative)
    add(captured_identity, 'captured-source:' + relative)

for name, item in d['reports'].items():
    add(item['receipt'], 'campaign:' + name)
    report = ci['reports'][name]['report']
    assert report['status'] == 'PASS' and ci['reports'][name]['receipt'] == item['receipt']
    for field in ('proof', 'controls'):
        receipt = report.get(field)
        if isinstance(receipt, dict) and set(receipt) == {'path', 'bytes', 'sha256'}:
            add(receipt, 'campaign:' + name + ':' + field)

for remote_name, local_name in (
        ('runtime95-binutils44-exact-workflow-aggregation.log', 'original-aggregation.log'),
        ('runtime95-binutils44-sequential-build-and-campaigns.log', 'original-build-and-campaigns.log')):
    raw = (EVIDENCE / 'original-failure' / local_name).read_bytes()
    receipt = dict(path=str(BASE / 'logs' / remote_name), bytes=len(raw), sha256=sha(raw))
    collect(receipt)
    add(receipt, 'original-workflow-log')

assert len(inputs) == 1117
manifest = dict(schema='heptakernel.runtime95-independent-aggregation-inputs.v1',
                source_commit=d['source_commit'], checker_commit=transaction['checker_commit'],
                original_workflow_status='FAIL', runtime=d['runtime'],
                reports={key: value['receipt'] for key, value in d['reports'].items()},
                source_input_count=483, native_objects_reread=95, input_count=len(inputs),
                inputs=[inputs[key] for key in sorted(inputs)], new_native_executions=0,
                new_guest_executions=0, peak_rss_kib=inventory_log['peak_rss_kib'])
raw = (json.dumps(manifest, sort_keys=True, indent=2) + '\n').encode()
assert raw[:len(prefix)] == prefix
expected = transaction['input_manifest']
assert inventory_log['manifest'] == expected
assert len(raw) == expected['bytes'] == 502088
assert sha(raw) == expected['sha256'] == '9c90780a45b45e63bf93d2991cf7a86b411d68a9058876e3e9dfc95a6eb9ca4c'
output = HERE / 'input-manifest.json'
output.write_bytes(raw)
packed = lzma.compress(raw, preset=3)
(HERE / 'input-manifest.json.xz').write_bytes(packed)
proof = dict(schema='heptakernel.runtime95-manifest-byte-reconstruction.v1', status='PASS',
             output=dict(path=str(output), bytes=len(raw), sha256=sha(raw)),
             original_remote_identity=expected, original_remote_digest_matched=True,
             complete_transferred_prefix_matched=True, transferred_prefix_bytes=len(prefix),
             transferred_prefix_sha256=sha(prefix), complete_prefix_records=len(prefix_rows),
             captured_source_rows=483, independently_matching_original_source_receipts=483,
             ordered_native_objects=95, matching_original_native_inventory_copies=len(inventories),
             distinct_input_files=1117, compressed=dict(bytes=len(packed), sha256=sha(packed)),
             canonical_xz_sha256=sha(compressed), canonical_json_sha256=sha(canonical),
             original_diagnostic_sha256=sha(diagnostic_raw),
             original_inventory_peak_rss_kib=inventory_log['peak_rss_kib'],
             source_commit=d['source_commit'], checker_commit=transaction['checker_commit'],
             remote_inputs_reread_during_reconstruction=False, native_executions=0, guest_executions=0,
             scope='Exact byte reconstruction from retained original identity records and transferred prefix, accepted only by the original complete SHA-256; not a new qualification run.')
(HERE / 'input-manifest-reconstruction.json').write_text(json.dumps(proof, sort_keys=True, indent=2) + '\n')
print(json.dumps(proof, sort_keys=True))
