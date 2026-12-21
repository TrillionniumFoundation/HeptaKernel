#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare current count catalogs with the published, authenticated runtime100 reports."""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
from pathlib import Path


ARCHIVE = 'validation/native-disk-init-loader-alias-start-runtime-20261220/binding-reports.json.xz'
ARCHIVE_SHA256 = 'e26e9b20661e27b3e07cb8fe36035129b691e84994fd2253303e64d1326bbf5f'
RAW_SHA256 = '3b9548a5d09997baf2f48801b760462030c312b05f6c5a804641ee00a19472f0'
BASELINE_BLOBS = {
    'descriptor-start': '90e1284da02831c893b09d7e3d7dc113c9ff44fe',
    'device-prepare': '2f8d999cd7a7c3b145b80ef0a5e733b2a9a86ec0',
    'import-prepare': '4cf66ebf76e9bd9b020bc8f91de46362f1415913',
}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def run(root, archive_path, prior_root):
    compressed = archive_path.read_bytes()
    assert len(compressed) == 80552
    assert digest(compressed) == ARCHIVE_SHA256
    raw = lzma.decompress(compressed)
    assert len(raw) == 1071631 and digest(raw) == RAW_SHA256
    bundle = json.loads(raw)
    records = {}
    for row in bundle['records']:
        encoded = row['text_utf8'].encode()
        assert len(encoded) == row['bytes'] and digest(encoded) == row['sha256']
        report = json.loads(encoded)
        key = report.get('schema')
        if key is not None:
            assert key not in records, key
            records[key] = (row, report)
    results = []
    for name, baseline_sha in BASELINE_BLOBS.items():
        path = 'compatibility/disk-init-' + name + '-ci-counts.json'
        current_raw = (root / path).read_bytes()
        catalog = json.loads(current_raw)
        assert catalog['schema'] == 'heptakernel.' + name + '-ci-counts.v1'
        assert set(catalog['campaigns']) == {'host', 'transport', 'binding'}
        fields = catalog['campaigns']['binding']
        row, report = records['heptakernel.disk-init-' + name + '-runtime-binding.v1']
        assert report['status'] == 'PASS'
        assert fields['current_runtime_native_object_count'] == 100
        assert report['current_runtime_native_object_count'] == 100
        matches = []
        for key, value in fields.items():
            assert isinstance(value, int) and not isinstance(value, bool) and value >= 0
            assert report[key] == value, (name, key, value, report[key])
            matches.append(dict(field=key, expected=value, observed=report[key]))
        prior_check = None
        if prior_root is not None:
            prior_raw = (prior_root / path).read_bytes()
            assert git_blob(prior_raw) == baseline_sha
            prior = json.loads(prior_raw)
            assert prior['campaigns']['binding']['current_runtime_native_object_count'] == 98
            differences = [dict(field=k, expected=v, observed=report[k])
                           for k, v in prior['campaigns']['binding'].items() if report[k] != v]
            assert differences == [dict(field='current_runtime_native_object_count', expected=98, observed=100)]
            corrected_prior = prior_raw.replace(b'"current_runtime_native_object_count": 98',
                                               b'"current_runtime_native_object_count": 100')
            assert corrected_prior == current_raw
            prior_check = dict(blob_sha=baseline_sha, mismatches=differences,
                               one_literal_change_only=True, host_and_transport_unchanged=True)
        results.append(dict(path=path, current_blob_sha=git_blob(current_raw),
                            current_sha256=digest(current_raw), current_bytes=len(current_raw),
                            report_path=row['path'], report_bytes=row['bytes'],
                            report_sha256=row['sha256'], binding_fields=matches,
                            prior_catalog=prior_check))
    return dict(schema='heptakernel.runtime100-ci-count-correction.v1', status='PASS',
                published_runtime_commit='64950595c9b3a13697d6dde5d1b70a4cd0bf7665',
                baseline_commit='23b2a473455134d1d519dddd46724fa1f752fee8',
                archive=dict(path=ARCHIVE, bytes=len(compressed), sha256=digest(compressed),
                             raw_bytes=len(raw), raw_sha256=digest(raw)),
                catalog_count=len(results), binding_field_comparisons=sum(len(r['binding_fields']) for r in results),
                new_native_builds=0, new_native_executions=0, new_guest_executions=0,
                host_and_transport_campaigns_reexecuted=False, full_workflows_executed=False,
                qualification_scope='Authenticated published binding reports and count catalog consistency only',
                catalogs=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--prior-root', type=Path)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve()
    report = run(root, args.archive or root / ARCHIVE, args.prior_root)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({k:report[k] for k in ('status', 'catalog_count', 'binding_field_comparisons',
                                          'new_native_executions', 'new_guest_executions')}))


if __name__ == '__main__':
    main()
