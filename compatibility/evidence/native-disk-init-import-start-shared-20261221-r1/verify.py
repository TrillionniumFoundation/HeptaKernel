#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read retained native102 evidence without executing a compiler or image."""
from pathlib import Path
import hashlib
import json
import lzma
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Evidence readback requires assertions')

ROOT = Path(__file__).resolve().parent
ORIGIN = '/home/qq/heptakernel-a94-import-start102-native-r1/'
ARCHIVE = 'native102-shared-raw-evidence.tar.xz'
ARCHIVE_SHA = 'b62787dbb10901e7f9111678df19a736a683a52ff96dc7bdc1de6181cea780b5'
TAR_SHA = '286e538dd812001d7400a4f1ea241731c5ef8896ef3b8be6736a2af885486553'
MANIFEST_SHA = '7a34f1a27a5051bd4f57e169c21c7fbfd9b0c550f9ea53d29f2333629be1525e'
COPIES = {
    'build/a94-import-start-native102-controls-r2/report.json': 'native-controls18.json',
    'build/a94-import-start-linked102-controls-r2/report.json': 'linked-controls25.json',
    'build/a94-import-start-bootstrap-r1/report.json': 'bootstrap-report.json',
    'build/a94-import-start-native102-r3/import-start/report.json': 'shared-component-r3-report.json',
    'build/a94-import-start-native102-r3/inventory-extension.json': 'inventory-r3.json',
    'build/a94-import-start-native102-driver-r3/result.json': 'native-r3-driver-result.json',
    'build/a94-native102-source-commit-readback.json': 'source-commit-readback.json',
    'build/a94-image102-source-transfer.json': 'public-source-transfer.json',
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fingerprint(value):
    return sha(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())


def relative(path):
    assert path.startswith(ORIGIN)
    result = path[len(ORIGIN):]
    assert result and str(Path(result)) == result and '..' not in Path(result).parts
    return result


def check_controls(report, count):
    assert report['status'] == 'PASS' and report['rejected_controls'] == count
    assert len(report['controls']) == len({row['name'] for row in report['controls']}) == count
    assert all(row['status'] == 'REJECT' and row['executed'] is False for row in report['controls'])
    assert report['native_executions'] == report['guest_executions'] == report['changed_image_executions'] == 0
    assert report['runtime_qualified'] is False and report['full_linux_acceptance'] == 'HOLD'


def native_projection(report):
    return dict(schema=report['schema'], status=report['status'], output=report['output'],
        count=report['linked_object_count'], paths=report['object_paths'], hashes=report['object_sha256'],
        sources=report['source_inputs'], fingerprint=fingerprint(report),
        preserved=report.get('preserved_callback_dispatch_runtime_report'),
        part=report.get('import_start'), indices=report.get('import_start_provider_indices'))


def verify():
    index = json.loads((ROOT / 'package-index.json').read_bytes())
    present = {path.name for path in ROOT.iterdir() if path.is_file() and path.name != 'package-index.json'}
    assert present == set(index['files'])
    for name, row in index['files'].items():
        raw = (ROOT / name).read_bytes()
        assert row == dict(bytes=len(raw), sha256=sha(raw)), name
    packed = (ROOT / ARCHIVE).read_bytes()
    assert len(packed) == 6669576 and sha(packed) == ARCHIVE_SHA
    assert hashlib.sha1(b'blob ' + str(len(packed)).encode() + b'\0' + packed).hexdigest() == '3f65f0566c0360896c2091ebcba0449a944fe476'
    digest = hashlib.sha256()
    with lzma.open(ROOT / ARCHIVE, 'rb') as stream:
        while block := stream.read(1048576):
            digest.update(block)
    assert digest.hexdigest() == TAR_SHA
    summary = json.loads((ROOT / 'qualification-readback.json').read_bytes())
    observed, originals, additions, copies = {}, {}, {}, set()
    manifest = previous = binding = None
    with tarfile.open(ROOT / ARCHIVE, 'r|xz') as archive:
        for member in archive:
            name = member.name
            assert member.isfile() and not Path(name).is_absolute() and '..' not in Path(name).parts
            assert name == str(Path(name))
            raw = archive.extractfile(member).read()
            if name == 'RAW-MANIFEST.json':
                assert manifest is None and sha(raw) == MANIFEST_SHA
                manifest = json.loads(raw)
                continue
            assert name not in observed
            observed[name] = dict(path=ORIGIN + name, bytes=len(raw), sha256=sha(raw))
            if name in COPIES:
                assert raw == (ROOT / COPIES[name]).read_bytes()
                copies.add(name)
            if name in ('build/a94-import-start-native102-r2/report.json', 'build/a94-import-start-native102-r3/report.json'):
                additions[name] = native_projection(json.loads(raw))
            elif name.startswith('build/a94-runtime101-for102-r') and name.endswith('/native/report.json'):
                originals[name] = native_projection(json.loads(raw))
            elif name == summary['predecessor_runtime_archive_member']:
                value = json.loads(raw)
                assert value['status'] == 'BUILT' and value['native_linked_object_count'] == 101
                previous = dict(native=fingerprint(value['native']), sources=value['source_inputs'])
            elif name == 'build/a94-import-start-linked102-r2/link-report.json':
                binding = json.loads(raw)['executable_binding']
    assert manifest == observed and len(observed) == 2371
    assert sum(row['bytes'] for row in observed.values()) == 238103550
    assert copies == set(COPIES) and len(additions) == len(originals) == 2
    assert previous is not None and binding is not None
    for row in previous['sources'].values():
        assert observed[relative(row['path'])] == row
    assert len(previous['sources']) == summary['predecessor_source_inputs'] == 548
    for name, added in additions.items():
        retained = added['preserved']; original_name = relative(retained['path'])
        assert observed[original_name] == retained
        old = originals[original_name]
        assert old['status'] == added['status'] == 'COMPILED' and old['count'] == 101 and added['count'] == 102
        assert added['paths'][:101] == old['paths'] and added['hashes'][:101] == old['hashes']
        assert len(set(added['paths'])) == 102 and len(added['hashes']) == 102
        for path, expected in zip(added['paths'], added['hashes'], strict=True):
            assert observed[relative(path)]['sha256'] == expected
        for row in added['sources'].values():
            frozen = relative(added['output']) + '/inputs/' + relative(row['path'])
            assert (observed[frozen]['bytes'], observed[frozen]['sha256']) == (row['bytes'], row['sha256'])
        part = added['part']; graph = part['graph']['prelink']; stack = part['stack']
        assert (part['caller_object_compiles'], part['provider_object_compiles'], part['native_gate_calls_with_subject_objects']) == (2, 0, 1)
        assert (graph['code'], graph['objects'], graph['records'], graph['relocations'], graph['object_capacity']) == (0, 3, 5, 2, 24)
        assert added['indices'] == {'native_disk_init_import_prepare': 96, 'ext2_vfs_import': 25}
        assert stack['required_stack_bytes'] == 3 * (20440 + 8) + 4096 == 65440
        assert stack['fixed_stack_bytes'] == 65536 and stack['standalone_only'] is True
        assert stack['full_runtime_stack_proof_required'] is True
        if name.endswith('r3/report.json'):
            assert previous['native'] == old['fingerprint']
            assert summary['stack'] == stack and summary['subject_graph'] == graph
    for filename, count in (('native-controls18.json', 18), ('linked-controls25.json', 25)):
        check_controls(json.loads((ROOT / filename).read_bytes()), count)
    linked_controls = json.loads((ROOT / 'linked-controls25.json').read_bytes())
    assert linked_controls['legacy_callback_checker_tail_constraint_retained'] is True
    assert linked_controls['complete_native_link_binding_qualified'] is True
    assert [row['bits'] for row in binding['images']] == [64, 32]
    assert all(len(row['native']) == 102 for row in binding['images'])
    boot, timer = binding['bootcall_aggregate'], binding['timercall_aggregate']
    assert (boot['object_inventory_count'], boot['contributing_objects'], boot['metadata_bytes'], boot['metadata_records'], boot['external_call_sites']) == (102, 3, 2656, 8, 5)
    assert (timer['object_inventory_count'], timer['metadata_bytes']) == (99, 672)
    assert summary['bootcall_aggregate'] == boot and summary['timercall_aggregate'] == timer
    assert summary['ordinary_metadata_bytes'] == linked_controls['ordinary_metadata_bytes'] == 48832
    transfer = json.loads((ROOT / 'transfer-receipt.json').read_bytes())
    offset = 0
    for row in transfer['chunks']:
        assert row['version'] == transfer['version'] and row['offset'] == offset
        block = packed[offset:row['next_offset']]
        assert len(block) == row['next_offset'] - offset and sha(block) == row['chunk_sha256']
        offset = row['next_offset']
    assert offset == len(packed) and len(transfer['chunks']) == 102
    assert summary['full_runtime102_qualified'] is summary['default_runtime_selected'] is False
    assert summary['guest_executions'] == summary['native_executions'] == summary['changed_image_executions'] == 0
    assert summary['full_linux_acceptance'] == 'HOLD'
    return dict(status='PASS', verification_scope='archive-integrity-and-retained-receipt-coherence',
        retained_files=2371, native_build_receipts=2, linked_native_images=2,
        rejection_records_without_linked_images=18, rejection_records_with_linked_images=25,
        compiler_executions=0, guest_executions=0, default_runtime_selected=False, full_linux_acceptance='HOLD')


if __name__ == '__main__':
    print(json.dumps(verify(), sort_keys=True))
