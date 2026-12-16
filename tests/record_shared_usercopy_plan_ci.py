#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay shared user-copy planner transcripts without adding native calls.

The authored inventory calls only ReplayCampaign.check and its Counter.
Complete roots, pre/post guards and numeric allocation spans are saved trace
evidence. No saved address is dereferenced and no native provider is invoked.
"""
from __future__ import annotations
import argparse
import ast
from collections import Counter
import gzip
import json
import os
from pathlib import Path
import re
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Shared user-copy receipts require Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
import disk_init_shared_usercopy_plan_build_support as support
import test_disk_init_shared_usercopy_plan as host

PHASES = ('normal_cases', 'request_cases', 'owner_cases', 'interval_samples',
          'heap_cases', 'epoch_cases')
INTEGRATION = ('.github/workflows/native-hia-shared-usercopy-plan.yml',
               'tools/shared_usercopy.mk', 'tests/record_shared_usercopy_plan_ci.py',
               'docs/native-disk-init-shared-usercopy-plan.md', 'Makefile')
GUARD = 32
GUARDS = [(bytes([value])*(2*GUARD)).hex() for value in (0x93, 0xa1, 0xb7)]


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        assert key not in result, ('duplicate JSON member', key)
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


class Readbacks:
    """Retain and reread complete byte identities, including copied inputs."""
    def __init__(self):
        self.files = {}

    def read(self, row):
        assert set(row) == {'path', 'bytes', 'sha256'}
        path = Path(row['path'])
        assert path.is_absolute() and type(row['bytes']) is int
        assert row['bytes'] >= 0 and re.fullmatch(r'[0-9a-f]{64}', row['sha256'])
        assert support.identity(path) == row
        raw = path.read_bytes()
        assert (len(raw), support.sha(raw)) == (row['bytes'], row['sha256'])
        key = str(path.resolve())
        if key in self.files:
            assert self.files[key] == row
        self.files[key] = row
        return raw

    def tree(self, value):
        if isinstance(value, dict):
            if {'path', 'bytes', 'sha256'} <= value.keys():
                self.read({key: value[key] for key in ('path', 'bytes', 'sha256')})
            for child in value.values():
                self.tree(child)
        elif isinstance(value, list):
            for child in value:
                self.tree(child)

    def finish(self):
        for row in self.files.values():
            self.read(row)
        return dict(unique_files=len(self.files),
                    complete_file_bytes=sum(row['bytes'] for row in self.files.values()),
                    every_bound_file_reread=True)


def source_inventory():
    dependencies = {
        Path(host.__file__).resolve(), Path(host.coordinator.__file__).resolve(),
        Path(host.policy.__file__).resolve(), Path(host.ownership.__file__).resolve(),
        Path(host.ownership.pmm_reference.__file__).resolve(),
        Path(host.ownership.claim_reference.__file__).resolve(),
        Path(host.combined.__file__).resolve(), Path(host.legacy.__file__).resolve(),
        ROOT/'tests/test_pmm_multi_arena.py',
    }
    paths = set(support.source_paths()) | set(host.legacy.support.source_paths()) | dependencies
    return {str(path.relative_to(ROOT)): path for path in sorted(paths)}


def copied_sources(rows, paths, output, reads, *,absolute_keys=False):
    expected = {str(path) if absolute_keys else name for name, path in paths.items()}
    assert set(rows) == expected
    copied = set()
    for name, path in paths.items():
        row = rows[str(path) if absolute_keys else name]
        assert Path(row['path']) == path
        raw = reads.read(row)
        target = output/'inputs'/name
        assert not target.is_symlink()
        saved = dict(path=str(target.resolve()), bytes=len(raw), sha256=support.sha(raw))
        assert reads.read(saved) == raw
        copied.add(name)
    actual = {str(path.relative_to(output/'inputs'))
              for path in (output/'inputs').rglob('*') if path.is_file()}
    assert actual == copied
    return len(copied)


def inventory_protocol():
    """Bind the functions invoked by replay and their small campaign interface."""
    raw = Path(host.__file__).read_text()
    tree = ast.parse(raw, filename=host.__file__)
    definitions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    result = {}
    for name in ('states', *PHASES, 'joint_lifetimes', 'model', 'owner_model'):
        node = definitions[name]
        if name in (*PHASES, 'joint_lifetimes'):
            assert node.args.args[0].arg == 'c'
            for part in ast.walk(node):
                if isinstance(part, ast.Attribute) and isinstance(part.value, ast.Name):
                    if part.value.id == 'c':
                        assert part.attr in ('check', 'counts')
        text = ast.get_source_segment(raw, node).encode()
        result[name] = dict(bytes=len(text), sha256=support.sha(text))
    return result

def guard_transcript(row, roots):
    """Check recorded bytes and numeric spans without dereferencing addresses."""
    assert row['guard_side_bytes'] == GUARD
    assert row['canaries_expected'] == row['canaries_before'] == row['canaries_after'] == GUARDS
    assert row['precall_canary_bytes_compared'] == row['canary_bytes_compared'] == 6*GUARD
    allocated, payload = row['allocated_spans'], row['payload_spans']
    assert len(allocated) == len(payload) == len(roots) == 3
    for outer, inner, root in zip(allocated, payload, roots, strict=True):
        assert isinstance(outer, list) and isinstance(inner, list)
        assert len(outer) == len(inner) == 2
        assert all(type(value) is int for value in outer+inner)
        low, high = outer
        begin, end = inner
        assert 0 < low <= begin <= end < high < 1 << 64
        assert begin == low+GUARD and end+GUARD == high
        assert end-begin == len(root) and high-low == len(root)+2*GUARD
    assert host.disjoint(allocated)
    assert row['all_canaries_retained'] is True
    assert row['allocated_roots_nonoverlapping'] is True
    return dict(allocated_spans=allocated, payload_spans=payload, guard_side_bytes=GUARD,
                canaries_expected=GUARDS, canaries_before=GUARDS, canaries_after=GUARDS,
                precall_canary_bytes_compared=6*GUARD, canary_bytes_compared=6*GUARD)


class ReplayCampaign:
    def __init__(self, report, output, stream, reads):
        self.report, self.output, self.stream, self.reads = report, output, stream, reads
        self.counts, self.returns, self.names = Counter(), Counter(), set()
        self.payloads, self.seen = {}, {}
        for row in report['unique_root_payloads']:
            digest = row['sha256']
            assert digest not in self.payloads
            assert Path(row['path']).resolve() == output/'roots'/(digest+'.bin')
            self.reads.read(row)
            self.payloads[digest] = row
        actual = {str(path.resolve()) for path in (output/'roots').rglob('*') if path.is_file()}
        assert actual == {str(Path(row['path']).resolve()) for row in self.payloads.values()}

    def root(self, row):
        assert self.payloads[row['sha256']] == row
        raw = self.reads.read(row)
        self.seen.setdefault(row['sha256'], row)
        return raw

    def check(self, name, q, owners, before=None, *,wanted=None, prefix=None, phase='contract'):
        assert name not in self.names, name
        self.names.add(name)
        if before is None:
            before = host.ownership.pattern(192, 31+len(self.names)%211)
        roots = [bytes(q), bytes(owners), bytes(before)]
        expected = host.model(*roots)
        if wanted is not None:
            assert expected['signed_status'] == wanted, name
        if prefix is not None:
            assert expected.get('prefix') == prefix, name
        line = self.stream.readline()
        assert line, ('missing trace row', name)
        row = decode(line)
        assert len(row['before']) == len(row['after']) == 3
        assert [self.root(item) for item in row['before']] == roots, name
        observed = [self.root(item) for item in row['after']]
        assert type(row['status']) is type(row['signed_status']) is int
        assert row['status'] == expected['status']
        assert row['signed_status'] == expected['signed_status']
        assert observed == roots[:2]+[expected['output']], name
        guards = guard_transcript(row, roots)
        self.counts['native_entry_calls'] += 1
        self.counts['normal_returns'] += 1
        self.counts[phase+'_calls'] += 1
        self.counts['complete_root_bytes_compared'] += sum(map(len, roots))
        self.counts['canary_bytes_compared'] += 6*GUARD
        self.counts['precall_canary_bytes_compared'] += 6*GUARD
        self.counts['readonly_input_bytes_compared'] += len(q)+len(owners)
        self.counts['nonoverlapping_allocated_root_checks'] += 1
        self.returns[str(expected['signed_status'])] += 1
        if expected['status']:
            assert observed[2] == roots[2]
            self.counts['full_refusal_preservation_checks'] += 1
        else:
            segments, copied, count = expected['segments'], expected['prefix'], host.get(q,32)
            self.counts['successes'] += 1
            self.counts['segments'] += len(segments)
            self.counts['zero_count_successes'] += int(count == 0)
            self.counts['positive_zero_prefix_successes'] += int(count > 0 and copied == 0)
            self.counts['partial_prefix_successes'] += int(0 < copied < count)
            self.counts['complete_prefix_successes'] += int(count > 0 and copied == count)
            self.counts['two_segment_successes'] += int(len(segments) == 2)
            self.counts['expected_pte_ad_cleared_checks'] += len(segments)
            assert not any(segment[-1] & 0x60 for segment in segments)
            assert observed[2][64+64*len(segments):] == bytes(128-64*len(segments))
        expected_row = dict(index=self.counts['native_entry_calls'], name=name, phase=phase,
            status=expected['status'], signed_status=expected['signed_status'],
            before=row['before'], after=row['after'],
            expected_output_sha256=support.sha(expected['output']), prefix=expected.get('prefix'),
            expected_segments=expected.get('segments'), all_canaries_retained=True,
            allocated_roots_nonoverlapping=True, complete_root_bytes_compared=sum(map(len, roots)),
            readonly_inputs_unchanged=True, **guards)
        assert row == decode(json.dumps(expected_row)), name
        expected['observed_output'] = observed[2]
        return expected

def replay(report, output, reads):
    protocol = inventory_protocol()
    assert Path(report['trace']['path']).resolve() == output/'trace.jsonl.gz'
    reads.read(report['trace'])
    with gzip.open(output/'trace.jsonl.gz', 'rt', encoding='utf-8') as stream:
        campaign = ReplayCampaign(report, output, stream, reads)
        snapshots = host.states()
        for name in PHASES:
            getattr(host, name)(campaign, snapshots)
        host.joint_lifetimes(campaign)
        assert stream.read() == '', 'unexpected extra trace rows'
    assert list(campaign.seen.values()) == report['unique_root_payloads']
    assert campaign.counts['native_entry_calls'] == campaign.counts['normal_returns'] == len(campaign.names)
    assert dict(campaign.counts) == report['counts']
    assert dict(campaign.returns) == report['native_return_counts']
    assert set(campaign.returns) == {'0', '-5', '-14', '-22'}
    for key in ('partial_prefix_successes', 'two_segment_successes',
                'positive_zero_prefix_successes', 'zero_count_successes'):
        assert campaign.counts[key] > 0
    assert campaign.counts['maximum_epoch_readable_snapshots'] == 4
    assert campaign.counts['joint_lifetime_snapshots'] == 49
    for key in ('heap_only_global_epoch_plan_changes',
                'same_address_same_physical_reuse_epoch_changes',
                'byte_only_changes_preserve_mapping_plan_identity',
                'legacy_output_replaced_with_global_epoch_plan',
                'joint_lifetime_fixtures', 'physical_capacity_boundary_pairs'):
        assert campaign.counts[key] == 1
    return dict(counts=dict(campaign.counts), native_return_counts=dict(campaign.returns),
        normal_return_calls=campaign.counts['normal_returns'],
        unique_root_payloads=len(campaign.payloads), inventory_functions=protocol,
        inventory_order=['states', *PHASES, 'joint_lifetimes'], inventory_seed=host.SEED,
        exact_inventory_regenerated=True, complete_before_and_after_roots_replayed=True,
        complete_output_independently_recomputed=True, complete_refusal_outputs_preserved=True,
        raw_precall_and_postcall_canaries_replayed=True,
        recorded_allocation_lengths_and_nonoverlap_checked=True,
        recorded_numeric_addresses_dereferenced=False,
        historical_process_allocations_independently_reobserved=False,
        native_calls_added=0, old_native_planner_calls_added=0,
        physical_backend_calls_added=0, guest_executions_added=0)


def verify_scope(report):
    assert report['root_bytes'] == [64, 65600, 192]
    for key in ('ordinary_component_only', 'expected_outputs_from_independent_interval_model',
                'all_complete_roots_compared', 'all_readonly_inputs_and_canaries_retained',
                'all_error_outputs_preserved', 'all_sources_compilers_objects_and_saved_roots_reread',
                'numerical_geometry_does_not_establish_actual_pointer_identity',
                'authored_table_ad_bits_are_not_hardware_observations',
                'old_fixtures_repacked_for_v2', 'lifecycle_snapshots_authored_by_reference_model',
                'global_epoch_and_heap_only_identity_checks',
                'equality_checks_performed_by_host_harness_after_native_returns'):
        assert report[key] is True, key
    for key in ('actual_runtime_graph', 'physical_memory_access', 'runtime_qualified',
                'owner_provider_calls_individually_instrumented',
                'source_level_concurrent_publication_or_fault_safety_proof_claimed',
                'actual_heap_pt0_observed', 'privileged_consumer_qualified',
                'stale_plan_rejection_by_privileged_consumer_qualified',
                'physical_capacity_increased'):
        assert report[key] is False, key
    for key in ('user_bytes_copied', 'guest_boots', 'syscalls_executed',
                'privileged_host_executions', 'live_page_tables_modified',
                'cr3_or_tlb_operations', 'old_native_planner_entry_calls',
                'actual_mapping_publications_executed', 'actual_physical_allocations_executed'):
        assert type(report[key]) is int and report[key] == 0, key
    assert report['full_linux_acceptance'] == 'HOLD'


def strict_git():
    expected = os.environ['GITHUB_SHA']
    assert re.fullmatch(r'[0-9a-f]{40}', expected)
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    assert head == expected
    result = subprocess.run(['git', 'status', '--porcelain', '--untracked-files=all'],
                            cwd=ROOT, capture_output=True, check=True)
    assert result.stdout == result.stderr == b''
    return head


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--outputs-root', type=Path, default=ROOT/'build')
    parser.add_argument('--receipt-dir', type=Path, default=ROOT/'build/shared-usercopy-ci')
    args = parser.parse_args()
    head = strict_git()
    base, receipt_dir = args.outputs_root.resolve(), args.receipt_dir.resolve()
    output = base/'shared-usercopy-host'
    assert not receipt_dir.exists(), 'receipt destination must be fresh'
    reads = Readbacks()
    host_identity = support.identity(output/'report.json')
    report = decode(reads.read(host_identity))
    assert report['schema'] == 'heptakernel.disk-init-shared-usercopy-plan-host-qualification.v2'
    assert report['status'] == 'PASS' and Path(report['output']).resolve() == output
    verify_scope(report)
    native_identity = report['native_build_report']
    assert Path(native_identity['path']).resolve() == output/'native/report.json'
    native = decode(reads.read(native_identity))
    assert native == report['native_build']
    assert native['status'] == 'COMPILED'
    assert Path(native['output']).resolve() == output/'native'
    built = support.verify(native)
    assert built['base_ownership']['status'] == 'COMPILED'
    reads.tree(report)
    source_count = copied_sources(report['source_inputs'], source_inventory(), output, reads)
    for component, paths in ((built, support.source_paths()),
                             (built['base_ownership'], support.ownership.source_paths())):
        copied_sources(component['source_inputs'],
            {str(path.relative_to(ROOT)): path for path in paths},
            Path(component['output']), reads, absolute_keys=True)
        saved_report = support.identity(Path(component['output'])/'report.json')
        assert decode(reads.read(saved_report)) == component
    assert reads.read(report['python']) == Path(sys.executable).resolve().read_bytes()
    assert report['python'] == support.identity(Path(sys.executable).resolve())
    library = reads.read(built['shared_library'])
    section = support.common.object_support.elf(library)['sections']['.text']
    loaded = dict(bytes=len(section['data']), sha256=support.sha(section['data']),
                  complete_loaded_text_unchanged=True)
    assert report['loaded_native_text'] == loaded
    assert built['graph']['linked']['native_observations'] == []
    assert built['closure'] == dict(exports=sorted(support.EXPORTS.values()),
        imports=[support.author.IMPORT], closed=True, contract=1, register_words=6)
    observed = replay(report, output, reads)
    integrations = {name: support.identity(ROOT/name) for name in INTEGRATION}
    for row in integrations.values():
        reads.read(row)
    support.verify(built)
    complete = reads.finish()
    assert strict_git() == head
    receipt = dict(schema='heptakernel.shared-usercopy-plan-ci.v1', status='PASS',
        source_commit=head, strict_clean_git_tree=True,
        host_report=host_identity, native_build_report=native_identity,
        source_input_count=source_count, complete_expected_source_inventory_bound=True,
        replay=observed, artifact_readbacks=complete, integration_sources=integrations,
        saved_loaded_text_binding=loaded, complete_linked_text_bound=True,
        saved_loaded_text_receipt_matches_complete_disk_text=True,
        original_shared_library_loaded_by_recorder=False,
        native_calls_added_by_recorder=0, old_native_planner_calls_added_by_recorder=0,
        total_recorded_native_calls=observed['normal_return_calls'],
        compiled_numeric_control_calls=0,
        ordinary_component_only=True, runtime_qualified=False,
        syscall_12_qualified=False, physical_memory_access=False, user_bytes_copied=0,
        actual_heap_pt0_observed=False, privileged_consumer_qualified=False,
        stale_plan_rejection_by_privileged_consumer_qualified=False,
        physical_capacity_increased=False, actual_mapping_publications_executed=0,
        actual_physical_allocations_executed=0, guest_executions=0,
        standalone_or_runtime_stack_composition_qualified=False,
        full_hia_rewrite_complete=False, full_linux_acceptance='HOLD')
    receipt_dir.mkdir(parents=True, exist_ok=False)
    support.write_json(receipt_dir/'report.json', receipt)
    assert decode((receipt_dir/'report.json').read_bytes()) == receipt
    print('HEPTAKERNEL_SHARED_USERCOPY_RECEIPT_BEGIN')
    print(json.dumps(receipt, sort_keys=True))
    print('HEPTAKERNEL_SHARED_USERCOPY_RECEIPT_END')


if __name__ == '__main__':
    main()



