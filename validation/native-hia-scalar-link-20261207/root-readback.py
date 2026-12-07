#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read final bootstrap, native gate observations and independent review originals."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct
import tarfile


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--output', required=True, type=Path)
    ap.add_argument('--check-live', action='store_true')
    ap.add_argument('--make-source', type=Path)
    args = ap.parse_args()
    folder = Path(__file__).resolve().parent
    root = folder.parents[1]
    summary = json.loads((folder / 'summary.json').read_text())
    manifest = json.loads(gzip.decompress((folder / 'manifest.json.gz').read_bytes()))
    assert sha((folder / 'originals.tar.xz').read_bytes()) == summary['archive_sha256']
    data, by_hash = {}, {}
    with tarfile.open(folder / 'originals.tar.xz') as archive:
        members = archive.getmembers()
        assert [m.name for m in members] == [r['path'] for r in manifest]
        assert len({m.name for m in members}) == len(members)
        for item in manifest:
            name = item['path']
            member = archive.getmember(name)
            assert member.isfile() and member.mode == item['mode'] and not Path(name).is_absolute() and '..' not in Path(name).parts
            value = archive.extractfile(member).read()
            assert len(value) == item['bytes'] and sha(value) == item['sha256']
            data[name] = by_hash.setdefault(item['sha256'], value)
    assert len(manifest) == 1078 and sum(x['bytes'] for x in manifest) == 69255647
    report_raw = gzip.decompress((folder / 'report.json.gz').read_bytes())
    report = json.loads(report_raw)
    assert sha(report_raw) == summary['final_report_sha256'] and report_raw == data['final-qualification/report.json']
    bootstrap_raw = gzip.decompress((folder / 'bootstrap-report.json.gz').read_bytes())
    bootstrap = json.loads(bootstrap_raw)
    assert sha(bootstrap_raw) == summary['bootstrap_report_sha256'] and bootstrap_raw == data['final-bootstrap/report.json']
    assert report['status'] == bootstrap['status'] == 'PASS'
    compiler_bytes = [data['final-bootstrap/' + name] for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2')]
    assert all(raw == compiler_bytes[0] for raw in compiler_bytes)
    assert len(compiler_bytes[0]) == 762835 and sha(compiler_bytes[0]) == summary['compiler_sha256']
    seed = data['final-bootstrap/candidate/candidate-seed.hepta']
    successor = data['final-bootstrap/candidate/candidate-self.hepta']
    assert seed.split(b'\n', 1)[1] == successor.split(b'\n', 1)[1]
    assert seed.split(b'\n', 1)[0] == b'hia-asm.v1 hepta.hia.program.v8 selfhost_exec'
    assert successor.split(b'\n', 1)[0] == b'hia-asm.v1 hepta.hia.link-compiler.v1 selfhost_exec'
    if args.check_live:
        for name, expected in report['source_inputs'].items():
            path = args.make_source if name == 'Makefile' and args.make_source else root / name
            assert sha(path.read_bytes()) == expected, name
        for item in report['tools'].values():
            assert sha(Path(item['path']).read_bytes()) == item['sha256']
    workflow = by_hash[report['source_inputs']['.github/workflows/native-hia-scalar-link.yml']].decode()
    paths = re.findall(r'^      - (.+)$', workflow.split('permissions:\n', 1)[0], re.M)
    assert len(paths) == 2 * len(set(paths)) and set(report['source_inputs']) <= set(paths)
    assert 'make bootstrap-hia-link-scalar ' in workflow and 'make test-native-hia-scalar-link ' in workflow
    gates = report['gate_observations']
    assert len(gates) == 16
    for observation in gates:
        raw = data['final-qualification/' + observation['name'] + '.bundle']
        output = data['final-qualification/' + observation['name'] + '.gate-output']
        workspace = data['final-qualification/' + observation['name'] + '.gate-workspace']
        assert (sha(raw), sha(output), sha(workspace)) == (observation['input_sha256'], observation['output_sha256'], observation['workspace_sha256'])
        assert observation['actual'] == observation['expected']
        if observation['actual']:
            assert output == b'\xa5' * 256 and observation['refused_output_unchanged']
        else:
            marker, objects, records, relocations = struct.unpack_from('<4Q', output)
            native = observation['native_acceptance']
            assert marker == 3544415710694426952
            assert (objects, records, relocations) == (native['objects'], native['records'], native['relocations'])
    assert len(report['compiler_refusals']) == 14
    assert all(r['exit'] == 2 and r['output_bytes'] == 0 and r['output_sha256'] == sha(b'') for r in report['compiler_refusals'])
    legacy_raw = gzip.decompress((folder / 'legacy-report.json.gz').read_bytes())
    legacy = json.loads(legacy_raw)
    assert legacy_raw == data['final-qualification/legacy/report.json'] and sha(legacy_raw) == report['legacy']['report_sha256']
    assert len(legacy['rows']) == 18 and legacy['subject_executions'] == 0
    for row in legacy['rows']:
        observations = row['observations']
        assert observations['original'] == observations['candidate'] and row['complete_outputs_byte_identical']
        expected = observations['original']['sha256']
        assert expected in by_hash and len(by_hash[expected]) == observations['original']['bytes']
    review_raw = (folder / 'independent-review.json').read_bytes()
    review = json.loads(review_raw)
    assert review['status'] == 'PASS' and review['new_gate_calls'] == 6 and review['new_native_scalar_calls'] == 5
    assert review['script_sha256'] == sha((folder / 'independent-review.py').read_bytes())
    review_manifest = json.loads((folder / 'root-review-manifest.json').read_text())
    with tarfile.open(folder / 'root-review-originals.tar.xz') as archive:
        assert archive.getnames() == [x['path'] for x in review_manifest]
        for item in review_manifest:
            raw = archive.extractfile(item['path']).read()
            assert len(raw) == item['bytes'] and sha(raw) == item['sha256']
        assert archive.extractfile('report.json').read() == review_raw
        assert archive.extractfile('review.py').read() == (folder / 'independent-review.py').read_bytes()
    artifacts = json.loads((folder / 'artifacts.json').read_text())
    for name, item in artifacts.items():
        raw = (folder / name).read_bytes()
        assert len(raw) == item['bytes'] and sha(raw) == item['sha256'], name
    result = {'status': 'PASS', 'original_archive_payloads': len(manifest), 'original_archive_bytes': summary['archive_bytes'],
              'original_archive_sha256': summary['archive_sha256'], 'root_review_payloads': len(review_manifest),
              'root_review_archive_sha256': sha((folder / 'root-review-originals.tar.xz').read_bytes()),
              'four_compiler_images_byte_identical': True, 'compiler_bytes': len(compiler_bytes[0]),
              'bootstrap_source_body_identical': True, 'final_native_gate_cases': len(gates),
              'final_gate_codes': dict(Counter(str(r['actual']) for r in gates)), 'legacy_pairs_equal': 18,
              'compiler_refusals_empty_exit_two': 14, 'live_inputs_checked': len(report['source_inputs']) if args.check_live else 0,
              'ci_unique_paths': len(set(paths)), 'original_artifact_index_unchanged': True,
              'independent_three_object_compiles': 3, 'independent_gate_permutations': 6, 'independent_scalar_vectors': 5,
              'new_compiler_or_subject_executions_in_this_readback': 0, 'guest_executions': 0,
              'full_linux_acceptance': 'HOLD', 'script_sha256': sha(Path(__file__).read_bytes())}
    args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
