#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reread one owned TLS campaign, keeping host and guest observations separate."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS composition recording requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_tls_set_build_support as native
import test_disk_init_tls_owner as owner_host
import test_disk_init_tls_accept_user_snapshot as refresh_host
import test_disk_init_tls_set_host as set_host
import test_disk_init_tls_set_normal as normal


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def read_report(path, schema, status='PASS'):
    value = json.loads(Path(path).read_bytes())
    assert value['schema'] == schema and value['status'] == status, path
    return value


def verify_host(directory, original):
    """Recompute every complete root and allocation-reuse observation."""
    directory = Path(directory).resolve()
    report = read_report(directory / 'report.json', 'heptakernel.disk-init-tls-set-host.v1')
    assert report['original_graph_report'] == identity(original)
    assert report['test_source'] == identity(Path(set_host.__file__))
    for name, row in report['compile_and_link_files'].items():
        assert identity(directory / name) == row
    assert report['library'] == identity(directory / 'normal-host.so')
    seed = (directory / 'seed.bin').read_bytes()
    assert len(seed) == 32
    campaign = set_host.cases(seed)
    addresses, previous = {}, {}
    returned_counts = dict(initialize=0, set=0)
    backing_bytes = reused = 0
    with gzip.open(directory / 'calls.jsonl.gz', 'rt') as stream:
        for case, line in zip(campaign, stream, strict=True):
            row = json.loads(line)
            assert row['name'] == case['name'] and row['operation'] == case['operation']
            assert row['length'] == case['length']
            assert bytes.fromhex(row['before']) == case['before']
            status, expected = set_host.expected_root(case['operation'], case['before'], case['length'])
            assert row['result'] == status
            assert bytes.fromhex(row['after']) == owner_host.Root.guarded(expected)
            if case['previous'] is not None:
                prior = case['previous']
                assert row['pointer'] == addresses[prior]
                assert owner_host.Root.guarded(case['before']) == previous[prior]
                reused += 1
            addresses[case['name']], previous[case['name']] = row['pointer'], bytes.fromhex(row['after'])
            returned_counts[case['operation']] += 1
            backing_bytes += len(case['before'])
    assert report['calls'] == len(campaign) == sum(returned_counts.values())
    assert report['initialized_calls'] == returned_counts['initialize']
    assert report['set_calls'] == returned_counts['set']
    assert report['reused_allocation_calls'] == reused
    assert report['complete_guard_bytes'] == len(campaign) * 2 * set_host.GUARD
    assert report['complete_backing_bytes'] == backing_bytes
    assert report['real_privileged_provider_calls'] == report['guest_executions'] == 0
    assert report['loaded_text_reread'] and report['saved_normal_observations_replayed']
    build = json.loads(Path(original).read_bytes())
    objects = [build['objects'][role] for role in ('coordinator', 'owner', 'planner')]
    objects += [report['doubles'][role]['object'] for role in ('snapshot', 'set')]
    for role, raw in set_host.fixture_sources().items():
        double = report['doubles'][role]
        provider = json.loads(Path(build['provider_reports'][role]['path']).read_bytes())
        assert Path(double['source']['path']).read_bytes() == raw
        assert identity(double['source']['path']) == double['source']
        assert identity(double['compiler']['path']) == double['compiler']
        assert double['compiler'] == provider['compiler']
        assert identity(double['object']['path']) == double['object']
    raws = [Path(row['path']).read_bytes() for row in objects]
    gate = native.prelink.inspect_order(raws, (directory / 'admission/gate-output.bin').read_bytes())
    assert gate == report['ordinary_host_graph']
    assert native.prelink.bundle(raws) == (directory / 'admission/objects.bundle').read_bytes()
    assert set_host.bind_shared([raws[index] for index in gate['order']],
                                directory / 'normal-host.so') == report['ordinary_text_binding']
    return dict(calls=len(campaign), entries=returned_counts, reused_allocation_calls=reused,
                complete_backing_bytes=backing_bytes, complete_guard_bytes=report['complete_guard_bytes'],
                actual_privileged_provider_calls=0, replay_adds_calls=0)



def verify_refresh_host(directory, original):
    """Bind the complete fresh-snapshot trace, control sources and native objects."""
    directory = Path(directory).resolve()
    report = read_report(directory / 'report.json',
                         'heptakernel.disk-init-tls-accept-user-snapshot-host.v1')
    assert report['native_report'] == identity(original)
    build = json.loads(Path(original).read_bytes())
    native.owner.verify(build)
    observed = refresh_host.verify_saved(directory)
    assert report['observations'] == observed
    assert (observed['original_guarded_calls'], observed['original_control_witnesses'],
            observed['rejected_compiled_source_controls'], observed['compiled_source_variants'],
            observed['protected_original_normal_returns'], observed['controlled_fault_entries'],
            observed['total_native_normal_returns'], observed['total_native_entries']) == (
                3921, 11, 11, 13, 18, 4, 3961, 3965)
    assert observed['independent_replay_adds_calls'] == 0
    assert report['component'] == dict(owner_object=build['objects']['owner'],
        planner_object=build['objects']['planner'], shared_library=build['shared_library'],
        stack=build['stack'])
    assert report['original_lifecycle_oracle_source'] == identity(Path(owner_host.__file__))
    assert report['guest_executions'] == report['privileged_provider_calls'] == report['hardware_snapshot_calls'] == 0
    assert report['physical_task_authentication'] is report['runtime_qualified'] is False
    assert report['pending_failed_recovery_claimed'] is False
    assert report['accepted_refresh_mutates_exact_cache32_only'] is True
    assert report['loaded_text_reread'] is report['complete_owned_roots_compared'] is True
    assert report['protected_probes_have_complete_virtual_extents'] is True
    assert report['protected_probes_are_extra_shape_refusal_observations'] is True
    assert report['full_linux_acceptance'] == 'HOLD'
    expected_inputs = {str(path.relative_to(ROOT)) for path in refresh_host.source_paths()}
    assert set(report['source_inputs']) == expected_inputs
    for name, row in report['source_inputs'].items():
        assert identity(ROOT / name) == row
        assert identity(directory / 'inputs' / name)['sha256'] == row['sha256']
    planned = {row['name']: refresh_host.variant(row) for row in refresh_host.controls()}
    first = 'block start(binding:readbuf,snapshot:readbuf,owner:mutbuf)\n'
    planned['early-payload-read'] = refresh_host.variant(dict(name='early-payload-read',
        old=first, new=first + '  early_at:usize = const() {"value":0}\n'
            '  early_byte:u8 = buffer.load(binding,early_at)\n'))
    original_source = native.owner.SOURCE.read_bytes()
    start = original_source.index(('fn ' + refresh_host.EXPORT + '(').encode())
    prefix, tail = original_source[:start], original_source[start:]
    for index, root in ((1, 'binding'), (4, 'snapshot'), (7, 'owner')):
        old = f'  tls_v{index}:usize = buffer.len({root})'.encode()
        new = (f'  full_{root}:usize = buffer.len({root})\n'
               f'  low_{root}:u32 = int.cast(full_{root}) {{"mode":"wrap"}}\n'
               f'  tls_v{index}:usize = int.cast(low_{root}) {{"mode":"wrap"}}').encode()
        assert tail.count(old) == 1
        tail = tail.replace(old, new)
    planned['truncate-shape-lengths'] = prefix + tail
    assert [part['name'] for part in report['compiled_controls']] == list(planned)
    for part in report['compiled_controls']:
        name = part['name']
        control = directory / 'controls' / name
        assert json.loads((control / 'report.json').read_bytes()) == part
        caller = part['objects']['owner']
        assert Path(caller['path']).resolve() == control / 'objects/owner.o'
        assert (control / 'objects/owner.hepta').read_bytes() == planned[name]
        assert caller['source_sha256'] == part['source_sha256'] == native.sha(planned[name])
        assert caller['compiler_sha256'] == build['compilers']['disjoint']['sha256']
        assert caller['empty_PATH_identical_compiles'] == 2
        native.owner.inspect(caller, 'owner')
        raw = Path(caller['path']).read_bytes()
        for generation in range(2):
            assert (control / f'objects/owner.compile-{generation}.stdout').read_bytes() == raw
            assert (control / f'objects/owner.compile-{generation}.stderr').read_bytes() == b''
        assert part['objects']['planner'] == build['objects']['planner']
        provider_raw = Path(part['objects']['planner']['path']).read_bytes()
        assert native.owner.text_bindings(part['objects'], part['graph']['linked']['path']) == part['binding']
        gate = part['graph']['prelink']
        assert (gate['objects'], gate['records'], gate['relocations'], gate['object_capacity'], gate['code']) == (2, 8, 1, 24, 0)
        assert gate['admitted_object_sha256'] == [native.sha(raw), native.sha(provider_raw)]
        assert gate['linux_memfd_seals'] == 15
        assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
        bundle = native.owner.unified.bundle([raw, provider_raw])
        assert (control / 'admission/bundle.bin').read_bytes() == bundle
        assert native.sha(bundle) == gate['input_sha256']
        answer = (control / 'admission/gate-output.bin').read_bytes()
        assert len(answer) == 256 and answer[:8] == b'HIALVO01'
        assert struct.unpack_from('<3Q', answer, 8) == (2, 8, 1)
        assert list(struct.unpack_from('<2Q', answer, 32)) == gate['order']
        assert sorted(gate['order']) == [0, 1] and answer[48:] == bytes(208)
        assert native.sha(answer) == gate['output_sha256']
        assert native.sha((control / 'admission/gate-workspace.bin').read_bytes()) == gate['workspace_sha256']
    paths = {str(path.relative_to(directory)) for path in directory.rglob('*')
             if path.is_file() and path != directory / 'report.json'}
    assert set(report['artifacts']) == paths
    for name, row in report['artifacts'].items():
        assert identity(directory / name) == row
    return observed


def record(campaign, output):
    campaign, output = Path(campaign).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-tls-set-campaign.v1', status='FAIL',
                  replay_adds_native_calls=0, runtime_qualified=False,
                  full_hia_rewrite_complete=False, full_linux_acceptance='HOLD')
    try:
        source_commit = subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip()
        if os.environ.get('GITHUB_SHA'):
            assert source_commit == os.environ['GITHUB_SHA']
            subprocess.run(['git', '-C', str(ROOT), 'diff', '--exit-code'], check=True)
        original = campaign / 'coordinator-native/report.json'
        built = read_report(original, native.SCHEMA, 'COMPILED')
        native.verify(built)
        owner = read_report(campaign / 'owner-host/report.json', 'heptakernel.disk-init-tls-owner-host.v1')
        owner_observations = owner_host.verify_saved(campaign / 'owner-host')
        assert owner_observations == owner['observations']
        assert owner['privileged_provider_calls'] == owner['guest_executions'] == 0
        refresh = verify_refresh_host(campaign / 'owner-user-snapshot-host', campaign / 'owner-native/report.json')
        host = verify_host(campaign / 'coordinator-host', original)
        guest_path = campaign / 'coordinator-normal/report.json'
        guest = normal.verify(guest_path)
        assert guest['native_report'] == identity(original)
        guest_observations = dict(guest_executions=guest['guest_executions'],
            required_stack_bytes=guest['guest_stack']['required_stack_bytes'], **guest['totals'])
        gate = read_report(campaign / 'prelink/report.json', 'heptakernel.hia-tls-prelink-qualification.v1')
        assert gate['native_gate_calls'] == len(gate['observations']) + 1 == 40
        assert gate['original_tls_provider_objects'] and gate['altered_linked_text_rejected']
        assert gate['host_subject_calls'] == gate['guest_executions'] == 0
        source_paths = set(native.source_paths()) | {
            Path(__file__).resolve(), Path(owner_host.__file__).resolve(), Path(refresh_host.__file__).resolve(),
            Path(set_host.__file__).resolve(), Path(normal.__file__).resolve(),
            ROOT / 'tests/test_hia_tls_prelink.py', ROOT / '.github/workflows/native-disk-init-tls-set.yml'}
        source_paths.update(ROOT / name for name in guest['source_inputs'])
        sources = {}
        for path in sorted(source_paths):
            assert path.is_relative_to(ROOT) and path.is_file()
            relative = str(path.relative_to(ROOT))
            sources[relative] = identity(path)
            target = output / 'inputs' / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
            assert identity(target)['sha256'] == sources[relative]['sha256']
        artifacts = {str(path.relative_to(campaign)): identity(path)
                     for path in sorted(campaign.rglob('*')) if path.is_file()}
        for name, row in artifacts.items():
            assert identity(campaign / name) == row
        for name, row in sources.items():
            assert identity(ROOT / name) == row
        report.update(status='VERIFIED_SAVED_CAMPAIGN', source_commit=source_commit,
            github_actions=os.environ.get('GITHUB_ACTIONS') == 'true',
            original_native_graph=identity(original), normal_guest_report=identity(guest_path),
            native_gate_calls=gate['native_gate_calls'], owner_host=owner_observations,
            owner_user_snapshot_host=refresh,
            coordinator_host=host, coordinator_guest=guest_observations,
            source_inputs=sources, retained_files=artifacts,
            source_inputs_reread=len(sources), retained_files_reread=len(artifacts))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--campaign', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = record(args.campaign, args.output)
    print(json.dumps({key: report[key] for key in ('status', 'source_commit', 'native_gate_calls',
        'owner_host', 'owner_user_snapshot_host', 'coordinator_host', 'coordinator_guest', 'source_inputs_reread', 'retained_files_reread')},
        sort_keys=True))


if __name__ == '__main__':
    main()
