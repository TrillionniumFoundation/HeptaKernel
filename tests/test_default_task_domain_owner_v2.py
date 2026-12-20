#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Normal allocated-buffer behavior for versioned task-domain ownership."""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
import gzip
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Task-domain ownership behavior qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import default_task_domain_owner_v2_build_support as native
import default_task_domain_owner_cases as cases
import default_task_domain_owner_oracle as oracle

SCHEMA = 'heptakernel.default-task-domain-owner-host.v2'
PREPARED_SCHEMA = 'heptakernel.default-task-domain-owner-prepared.v2'
GUARD = 64
CALLER_SHA256 = '6f070917552a0e9e28525476ef281d28673b6ef4d5572a97c0c72529327aace8'
SYMBOLS = dict(zip(oracle.SIZES, native.EXPORTS, strict=True))
READONLY = dict(domain_init=(0,), domain_check=(0, 1), pair_check=(0, 1, 2))
MODEL_EFFECTS = ('owner_initialized', 'owner_check_passed', 'pair_check_passed')
sha, identity = native.sha, native.identity
DOC = ROOT / 'docs/native-default-task-domain-owner-v2-host.md'
MODEL_DOC = ROOT / 'docs/native-default-task-domain-owner-model.md'
WORKFLOW = ROOT / '.github/workflows/native-default-task-domain-owner-behavior.yml'
MODEL_DEPENDENCIES = (ROOT / 'tests/default_task_pool_pair_oracle.py',
                      ROOT / 'tests/default_task_pool_pair_cases.py')

# BEGIN OWNER V2 CONTRACT
HOST_CONTRACT = ROOT / 'compatibility/default-task-domain-owner-v2-host-contract.json'
HOST_CONTRACT_SHA256 = 'db99a18b5a6f5433c54ae5d9f279db0bbeecdb80bc6f3d5f36d28c4ab8ed1f99'
# END OWNER V2 CONTRACT

def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n', encoding='utf-8')

def encoded(value):
    assert 0 <= value <= oracle.MASK
    return dict(u64_decimal=str(value), little_endian_hex=value.to_bytes(8, 'little').hex())

def decoded(value):
    number = int(value['u64_decimal'])
    assert str(number) == value['u64_decimal'] and encoded(number) == value
    return number

def source_paths():
    verify_variant_derivation()
    return sorted(set(native.source_paths()) | {Path(__file__).resolve(), DOC, MODEL_DOC, WORKFLOW,
        Path(oracle.__file__).resolve(), Path(cases.__file__).resolve(), *MODEL_DEPENDENCIES,HOST_CONTRACT})

def save_sources(output):
    rows = {}
    for path in source_paths():
        name = str(path.relative_to(ROOT))
        raw = path.read_bytes()
        rows[name] = identity(path)
        saved = output / 'inputs' / name
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(raw)
        assert saved.read_bytes() == raw
    return rows

def reread_sources(output, rows):
    assert set(rows) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for name, row in rows.items():
        assert identity(ROOT / name) == row
        raw = (output / 'inputs' / name).read_bytes()
        assert len(raw) == row['bytes'] and sha(raw) == row['sha256']

def case_inventory(rows):
    inventory = []
    for ordinal, row in enumerate(rows):
        result, after, info = oracle.predict(row['entry'], row['before'], row['lengths'])
        inventory.append(dict(index=ordinal, name=row['name'], entry=row['entry'],
            category=row['category'], declared_lengths=list(row['lengths']),
            root_ids=list(row['root_ids']),
            reused=list(row['reused']), result=encoded(result), model_only_path=json.loads(json.dumps(info)),
            roots=[dict(bytes=len(before), before_sha256=sha(before), after_sha256=sha(next_raw))
                   for before, next_raw in zip(row['before'], after, strict=True)]))
    return inventory

def prepare(output):
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=PREPARED_SCHEMA, status='FAIL', output=str(output),
        actual_subject_calls=0, compiler_executions=0, guest_executions=0,
        privileged_subject_calls=0, host_qualified=False, runtime_qualified=False,
        source_control_compilations=0, preparation_is_not_native_execution=True)
    write_json(output / 'report.json', report)
    try:
        report['source_binding'] = native.source_binding()
        report['source_inputs'] = save_sources(output)
        seed = bytes(range(32))
        (output / 'seed.bin').write_bytes(seed)
        rows, design = cases.campaign(seed)
        inventory = case_inventory(rows)
        write_json(output / 'case-inventory.json', inventory)
        report.update(status='PREPARED', design=design, seed=identity(output / 'seed.bin'),
            case_inventory=identity(output / 'case-inventory.json'),
            python=identity(Path(sys.executable).resolve()))
        reread_sources(output, report['source_inputs'])
        write_json(output / 'report.json', report)
        assert verify_prepared(output)[0] == report
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report

def verify_prepared(output):
    output = Path(output).resolve()
    report = json.loads((output / 'report.json').read_bytes())
    assert report['schema'] == PREPARED_SCHEMA and report['status'] == 'PREPARED'
    assert oracle.SIZES == dict(domain_init=(16384, 4640), domain_check=(16384, 4640),
                               pair_check=(49408, 4640, 4640))
    assert tuple(SYMBOLS) == ('domain_init', 'domain_check', 'pair_check') and len(native.EXPORTS) == 3
    assert report['output'] == str(output)
    assert report['source_binding'] == native.source_binding()
    for name in ('actual_subject_calls', 'compiler_executions', 'guest_executions',
                 'privileged_subject_calls', 'source_control_compilations'):
        assert report[name] == 0
    assert report['host_qualified'] is report['runtime_qualified'] is False
    assert report['preparation_is_not_native_execution'] is True
    reread_sources(output, report['source_inputs'])
    for name in ('seed', 'case_inventory', 'python'):
        assert identity(report[name]['path']) == report[name]
    seed = (output / 'seed.bin').read_bytes()
    assert seed == bytes(range(32))
    rows, design = cases.campaign(seed)
    assert report['design'] == design
    assert json.loads((output / 'case-inventory.json').read_bytes()) == case_inventory(rows)
    return report, rows, design

class Root:
    def __init__(self, payload):
        self.length = len(payload)
        initial = self.guarded(payload)
        self.owner = C.create_string_buffer(initial, len(initial))
        self.address = C.addressof(self.owner)
        self.pointer = self.address + GUARD

    @staticmethod
    def guarded(payload):
        return b'\x69' * GUARD + bytes(payload) + b'\xb7' * GUARD

    def complete(self):
        return self.owner.raw

    def payload(self):
        raw = self.complete()
        assert raw[:GUARD] == b'\x69' * GUARD and raw[-GUARD:] == b'\xb7' * GUARD
        return raw[GUARD:-GUARD]

class Loaded:
    """Load only the ordinary, fully admitted, immutable subject library."""
    def __init__(self, built, snapshot):
        self.path = Path(built['shared_library']['path'])
        self.original = self.path.read_bytes()
        assert sha(self.original) == built['shared_library']['sha256']
        assert snapshot['payloads'] == [self.original] and snapshot['seals'] == 15
        self.snapshot = snapshot
        self.parsed = native.elf(self.original)
        self.library = C.CDLL(str(snapshot['paths'][0]))
        self.functions = {}
        for entry, name in SYMBOLS.items():
            function = getattr(self.library, name)
            function.argtypes = [C.c_void_p, C.c_uint64] * len(oracle.SIZES[entry])
            function.restype = C.c_uint64
            self.functions[entry] = function
        bases = {
            C.cast(getattr(self.library, name), C.c_void_p).value - self.parsed['symbols'][name]['value']
            for name in native.EXPORTS
        }
        assert len(bases) == 1
        self.base = bases.pop()
        self.text = self.parsed['sections']['.text']
        self.binding = native.text_bindings(built['caller'], self.path)
        assert self.binding == built['native_text_binding']
        self.reread()

    def reread(self):
        assert self.path.read_bytes() == self.original
        assert self.snapshot['paths'][0].read_bytes() == self.original
        for name in native.EXPORTS:
            assert C.cast(getattr(self.library, name), C.c_void_p).value == self.base + self.parsed['symbols'][name]['value']
        assert C.string_at(self.base + self.text['address'], self.text['size']) == self.text['data']

    def receipt(self):
        return dict(subject_library=identity(self.path), linux_memfd_seals=15,
            complete_loaded_text_bytes=self.text['size'],
            complete_loaded_text_sha256=sha(self.text['data']),
            all_three_exports_bound=True, complete_single_object_bound=True,
            zero_external_imports=True,
            no_subject_machine_code_changes=True, graph_prelink_capacity=24)

def json_line(stream, row):
    stream.write((json.dumps(row, sort_keys=True) + '\n').encode())
    stream.flush()

def validate_output(row, result, after, before):
    wanted, expected, info = oracle.predict(row['entry'], before, row['lengths'])
    assert result == wanted, (row['name'], encoded(result), encoded(wanted))
    assert after == expected, (row['name'], [sha(x) for x in after], [sha(x) for x in expected])
    for i in READONLY[row['entry']]:
        assert after[i] == before[i], (row['name'], 'readonly', i)
    for i, size in enumerate(oracle.SIZES[row['entry']]):
        assert after[i][size:] == before[i][size:], (row['name'], 'allocation tail', i)
    if tuple(row['lengths']) != oracle.SIZES[row['entry']]:
        assert result == (-22) & oracle.MASK and after == before
    # Every address carried in these roots is data. It is never dereferenced.
    assert set(info).issuperset({'model_import_path', *MODEL_EFFECTS})
    assert info['model_import_path'] == []
    assert all(isinstance(info[name], bool) for name in MODEL_EFFECTS)
    return info

def execute(rows, output, loaded, report):
    owners = {}
    counts = Counter()
    import_paths = Counter()
    results = Counter()
    logical = Counter()
    payload_bytes = guard_bytes = reuses = 0
    paths = {name: output / name for name in ('roots.jsonl.gz', 'attempts.jsonl', 'returns.jsonl')}
    with gzip.GzipFile(filename=str(paths['roots.jsonl.gz']), mode='wb', compresslevel=6, mtime=0) as journal, \
            paths['attempts.jsonl'].open('xb') as attempts, paths['returns.jsonl'].open('xb') as returns:
        for ordinal, row in enumerate(rows):
            roots = []
            reused = []
            for root_id, before in zip(row['root_ids'], row['before'], strict=True):
                if root_id in owners:
                    root = owners[root_id]
                    assert root.payload() == before, (row['name'], root_id, 'actual history changed')
                    reuses += 1
                    reused.append(root_id)
                else:
                    root = Root(before)
                    owners[root_id] = root
                roots.append(root)
            assert tuple(reused) == row['reused']
            intervals = sorted((r.address, r.address + len(r.owner)) for r in roots)
            assert all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:]))
            assert all(0 <= length <= root.length for root, length in zip(roots, row['lengths'], strict=True))
            before_guarded = [root.complete() for root in roots]
            before_row = dict(index=ordinal, stage='before', name=row['name'],
                root_ids=list(row['root_ids']), payload_addresses=[hex(r.pointer) for r in roots],
                allocation_ranges=[[hex(r.address), hex(r.address + len(r.owner))] for r in roots],
                guarded_hex=[x.hex() for x in before_guarded])
            # Complete original bytes reach the journal before entering HIA.
            json_line(journal, before_row)
            attempt = dict(index=ordinal, name=row['name'], entry=row['entry'],
                declared_lengths=list(row['lengths']),
                root_ids=list(row['root_ids']), reused=list(reused),
                payload_addresses=before_row['payload_addresses'],
                before_guarded_sha256=[sha(x) for x in before_guarded])
            loaded.reread()
            report['attempted_subject_calls'] += 1
            json_line(attempts, attempt)
            write_json(output / 'progress.json', dict(phase='before_call', index=ordinal,
                name=row['name'], attempted_subject_calls=report['attempted_subject_calls'],
                completed_subject_calls=report['actual_subject_calls'], guest_executions=0))
            arguments = [v for root, length in zip(roots, row['lengths'], strict=True)
                         for v in (root.pointer, length)]
            actual = int(loaded.functions[row['entry']](*arguments))
            report['actual_subject_calls'] += 1
            after_guarded = [root.complete() for root in roots]
            json_line(journal, dict(index=ordinal, stage='after', name=row['name'],
                guarded_hex=[x.hex() for x in after_guarded], result=encoded(actual)))
            returned = dict(index=ordinal, name=row['name'], result=encoded(actual),
                after_guarded_sha256=[sha(x) for x in after_guarded])
            json_line(returns, returned)
            write_json(output / 'progress.json', dict(phase='returned_before_validation', index=ordinal,
                name=row['name'], attempted_subject_calls=report['attempted_subject_calls'],
                completed_subject_calls=report['actual_subject_calls'], result=encoded(actual), guest_executions=0))
            # Preserve the actual return and every byte before assertions can fail.
            after = tuple(root.payload() for root in roots)
            info = validate_output(row, actual, after, row['before'])
            loaded.reread()
            counts[row['entry']] += 1
            results[str(actual)] += 1
            import_paths.update(info['model_import_path'])
            for name in MODEL_EFFECTS:
                logical[name] += int(info[name])
            payload_bytes += sum(len(x) for x in row['before']) + sum(len(x) for x in after)
            guard_bytes += 2 * len(roots) * (2 * GUARD)
    assert report['actual_subject_calls'] == report['attempted_subject_calls'] == len(rows) == cases.EXPECTED_CALLS
    assert counts == cases.EXPECTED_ENTRIES and reuses == cases.EXPECTED_REUSES
    assert len(owners) == cases.EXPECTED_ALLOCATIONS
    all_ranges = sorted((root.address, root.address + len(root.owner)) for root in owners.values())
    assert all(a[1] <= b[0] for a, b in zip(all_ranges, all_ranges[1:]))
    return dict(files={name: identity(path) for name, path in paths.items()},
        actual_calls=len(rows), actual_root_reuses=reuses, allocated_roots=len(owners),
        actual_by_entry=dict(sorted(counts.items())), actual_return_counts=dict(sorted(results.items())),
        complete_payload_bytes=payload_bytes, complete_guard_bytes=guard_bytes,
        model_effects_from_complete_root_readback=dict(sorted(logical.items())),
        model_import_path_counts=dict(sorted(import_paths.items())),
        original_import_calls_independently_counted=False,
        no_fixture_instrumentation_of_original_providers=True)

def iter_json(stream):
    for line in stream:
        yield json.loads(line)

def replay(rows, output, execution):
    for row in execution['files'].values():
        assert identity(row['path']) == row
    previous = {}
    addresses = {}
    ranges = {}
    reuses = payload_bytes = guard_bytes = 0
    counts = Counter()
    results = Counter()
    import_paths = Counter()
    logical = Counter()
    with gzip.open(output / 'roots.jsonl.gz', 'rb') as roots_file, \
            (output / 'attempts.jsonl').open('rb') as attempts_file, \
            (output / 'returns.jsonl').open('rb') as returns_file:
        roots, attempts, returns = map(iter_json, (roots_file, attempts_file, returns_file))
        for ordinal, row in enumerate(rows):
            before_row, after_row, attempt, returned = next(roots), next(roots), next(attempts), next(returns)
            assert before_row['index'] == after_row['index'] == attempt['index'] == returned['index'] == ordinal
            assert before_row['name'] == after_row['name'] == attempt['name'] == returned['name'] == row['name']
            assert before_row['stage'] == 'before' and after_row['stage'] == 'after'
            assert before_row['root_ids'] == attempt['root_ids'] == list(row['root_ids'])
            assert attempt['entry'] == row['entry'] and attempt['declared_lengths'] == list(row['lengths'])
            assert attempt['payload_addresses'] == before_row['payload_addresses']
            before_guarded = tuple(bytes.fromhex(x) for x in before_row['guarded_hex'])
            after_guarded = tuple(bytes.fromhex(x) for x in after_row['guarded_hex'])
            assert before_guarded == tuple(Root.guarded(x) for x in row['before'])
            assert list(map(sha, before_guarded)) == attempt['before_guarded_sha256']
            assert list(map(sha, after_guarded)) == returned['after_guarded_sha256']
            assert len(after_guarded) == len(before_guarded) == len(row['before'])
            after = tuple(raw[GUARD:-GUARD] for raw in after_guarded)
            assert after_guarded == tuple(Root.guarded(x) for x in after)
            assert [len(x) for x in after] == [len(x) for x in row['before']]
            actual = decoded(returned['result'])
            assert after_row['result'] == returned['result']
            info = validate_output(row, actual, after, row['before'])
            reused = []
            assert len(before_row['payload_addresses']) == len(before_row['allocation_ranges']) == len(row['root_ids'])
            for root_id, before, after_payload, address, interval in zip(
                    row['root_ids'], row['before'], after, before_row['payload_addresses'],
                    before_row['allocation_ranges'], strict=True):
                pointer = int(address, 16)
                lo, hi = map(lambda x: int(x, 16), interval)
                assert pointer >= GUARD and lo == pointer - GUARD and hi == pointer + len(before) + GUARD
                assert address == hex(pointer) and interval == [hex(lo), hex(hi)]
                if root_id in previous:
                    assert previous[root_id] == before and addresses[root_id] == address and ranges[root_id] == (lo, hi)
                    reused.append(root_id)
                    reuses += 1
                else:
                    addresses[root_id], ranges[root_id] = address, (lo, hi)
                previous[root_id] = after_payload
            assert reused == attempt['reused'] == list(row['reused'])
            counts[row['entry']] += 1
            results[str(actual)] += 1
            import_paths.update(info['model_import_path'])
            for name in MODEL_EFFECTS:
                logical[name] += int(info[name])
            payload_bytes += sum(map(len, row['before'])) + sum(map(len, after))
            guard_bytes += 2 * len(after) * (2 * GUARD)
        assert next(roots, None) is next(attempts, None) is next(returns, None) is None
    ordered = sorted(ranges.values())
    assert all(a[1] <= b[0] for a, b in zip(ordered, ordered[1:]))
    assert counts == cases.EXPECTED_ENTRIES
    assert reuses == execution['actual_root_reuses'] == cases.EXPECTED_REUSES
    assert len(previous) == execution['allocated_roots'] == cases.EXPECTED_ALLOCATIONS
    assert payload_bytes == execution['complete_payload_bytes']
    assert guard_bytes == execution['complete_guard_bytes']
    assert dict(sorted(counts.items())) == execution['actual_by_entry']
    assert dict(sorted(results.items())) == execution['actual_return_counts']
    assert dict(sorted(import_paths.items())) == execution['model_import_path_counts']
    assert dict(sorted(logical.items())) == execution['model_effects_from_complete_root_readback']
    return dict(status='PASS', complete_calls=len(rows), complete_root_reuses=reuses,
        complete_payload_bytes=payload_bytes, complete_guard_bytes=guard_bytes,
        complete_allocation_ranges=len(previous), no_reset_of_reused_roots=True,
        attempted_and_returned_journals_fully_replayed=True,
        additional_subject_calls=0, additional_guest_executions=0)

def scope():
    return dict(runtime_qualified=False, old_vm_consumers_compatible=False,
        physical_page_ownership_qualified=False, exclusive_bootstrap_authority_qualified=False,
        task_activation_qualified=False, default_wait4_qualified=False,
        fork_qualified=False, resource_reclamation_qualified=False, scheduler_qualified=False,
        hardware_observation_provenance_qualified=False,
        intermediate_publication_observed=False, atomic_ownership_qualified=False,
        ordinary_metadata_copy_is_not_a_physical_allocation=True,
        actual_physical_page_accesses=0, actual_hardware_observations=0,
        actual_task_activations=0, actual_wait_syscalls=0, actual_user_copyouts=0,
        actual_scheduler_blocks_or_wakes=0, actual_resource_reclamations=0,
        guest_executions=0, deliberate_fault_executions=0, protected_memory_probes=0,
        invalid_pointer_probes=0, modified_machine_code_executions=0,
        source_control_compilations=0, separately_compiled_c_fixtures=0,
        independently_observed_original_provider_calls=0, new_linux_reference_executions=0,
        physical_address_results_dereferenced=False,
        supplied_domain_and_book_records_are_controlled_data=True,
        full_linux_acceptance='HOLD')

def verify_saved(output):
    output = Path(output).resolve()
    report = json.loads((output / 'report.json').read_bytes())
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    assert all(report[name] == value for name, value in scope().items())
    assert report['output'] == str(output)
    reread_sources(output, report['source_inputs'])
    assert identity(report['native_report']['path']) == report['native_report']
    built = native.verify(json.loads(Path(report['native_report']['path']).read_bytes()))
    assert built['caller']['object_sha256'] == CALLER_SHA256
    assert report['object_sha256'] == built['graph']['object_sha256']
    assert report['standalone_stack'] == built['stack']
    assert report['native_text_binding'] == built['native_text_binding']
    assert identity(report['prepared_report']['path']) == report['prepared_report']
    prepared, rows, design = verify_prepared(Path(report['prepared_report']['path']).parent)
    assert report['design'] == design
    assert json.loads((output / 'case-inventory.json').read_bytes()) == case_inventory(rows)
    assert report['case_inventory'] == identity(output / 'case-inventory.json')
    assert report['prepared_case_inventory'] == prepared['case_inventory']
    assert report['actual_subject_calls'] == report['attempted_subject_calls'] == cases.EXPECTED_CALLS
    assert report['execution']['actual_calls'] == cases.EXPECTED_CALLS
    assert report['execution']['original_import_calls_independently_counted'] is False
    assert report['execution']['no_fixture_instrumentation_of_original_providers'] is True
    assert report['host_qualified'] is True
    assert report['count_status'] == 'complete-all-normal-returns'
    assert report['library']['subject_library'] == built['shared_library']
    expected_text = native.elf(Path(built['shared_library']['path']).read_bytes())['sections']['.text']
    assert report['library']['complete_loaded_text_bytes'] == expected_text['size']
    assert report['library']['complete_loaded_text_sha256'] == sha(expected_text['data'])
    assert report['library']['linux_memfd_seals'] == 15 and report['library']['graph_prelink_capacity'] == 24
    for name in ('all_three_exports_bound', 'complete_single_object_bound',
                 'zero_external_imports', 'no_subject_machine_code_changes'):
        assert report['library'][name] is True
    assert report['complete_readback'] == replay(rows, output, report['execution'])
    assert report['python'] == identity(Path(sys.executable).resolve())
    return report

def run(output, native_report, prepared_directory):
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), host_qualified=False,
                  actual_subject_calls=0, attempted_subject_calls=0,
                  count_status='incomplete; progress and journals retain latest known boundaries', **scope())
    write_json(output / 'report.json', report)
    try:
        assert C.sizeof(C.c_void_p) == C.sizeof(C.c_uint64) == 8
        prepared, rows, design = verify_prepared(prepared_directory)
        built = native.verify(json.loads(native_report.read_bytes()))
        assert built['caller']['object_sha256'] == CALLER_SHA256
        assert built['stack']['required_stack_bytes'] <= 65536
        report.update(native_report=identity(native_report),
            prepared_report=identity(prepared_directory / 'report.json'), design=design,
            prepared_case_inventory=prepared['case_inventory'],
            source_inputs=save_sources(output), python=identity(Path(sys.executable).resolve()),
            object_sha256=built['graph']['object_sha256'], standalone_stack=built['stack'],
            native_text_binding=built['native_text_binding'])
        inventory = case_inventory(rows)
        write_json(output / 'case-inventory.json', inventory)
        report['case_inventory'] = identity(output / 'case-inventory.json')
        write_json(output / 'report.json', report)
        library = built['shared_library']
        with native.unified.sealed_objects([Path(library['path'])], [library['sha256']]) as snapshot:
            loaded = Loaded(built, snapshot)
            report['library'] = loaded.receipt()
            report['execution'] = execute(rows, output, loaded, report)
            report['complete_readback'] = replay(rows, output, report['execution'])
            loaded.reread()
            assert report['library'] == loaded.receipt()
        assert native.verify(built) == built
        assert verify_prepared(prepared_directory)[0] == prepared
        reread_sources(output, report['source_inputs'])
        report.update(status='PASS', host_qualified=True, count_status='complete-all-normal-returns')
        write_json(output / 'report.json', report)
        assert verify_saved(output) == report
    except BaseException as error:
        report.update(status='FAIL', host_qualified=False, error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--replay-only', action='store_true')
    parser.add_argument('--native-report', type=Path)
    parser.add_argument('--prepared', type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    assert not (args.prepare_only and args.replay_only)
    if args.prepare_only:
        assert args.native_report is None and args.prepared is None
        result = prepare(output)
    elif args.replay_only:
        assert args.native_report is None and args.prepared is None
        result = verify_saved(output)  # No CDLL load or additional subject call.
    else:
        assert args.native_report is not None and args.prepared is not None
        result = run(output, args.native_report.resolve(), args.prepared.resolve())
    print(json.dumps(result, sort_keys=True))


# BEGIN OWNER V2 DERIVATION GUARD
def verify_variant_derivation():
    """Reconstruct every original host byte before preparation or replay."""
    contract_raw=HOST_CONTRACT.read_bytes();assert sha(contract_raw)==HOST_CONTRACT_SHA256
    c=json.loads(contract_raw);assert c['schema']=='heptakernel.default-task-domain-owner-host-derivation.v2'
    assert c['native_object_sha256']==CALLER_SHA256
    assert c['original_case_count']==cases.EXPECTED_CALLS==2381
    assert c['original_entries']==cases.EXPECTED_ENTRIES==dict(domain_init=93,domain_check=2137,pair_check=151)
    assert c['guard_bytes']==GUARD==64
    original_path=ROOT/c['original_host']['path'];original=original_path.read_bytes()
    assert c['original_host']==dict(path=str(original_path.relative_to(ROOT)),bytes=len(original),sha256=sha(original))
    for key,path in [('owner_v2_source',native.SOURCE),('owner_v2_abi',native.ABI),('original_oracle',Path(oracle.__file__)),('original_cases',Path(cases.__file__))]:
        raw=path.read_bytes();assert c[key]==dict(path=str(path.relative_to(ROOT)),bytes=len(raw),sha256=sha(raw))
    raw=Path(__file__).read_bytes()
    start=b'\n# BEGIN OWNER V2 DERIVATION GUARD\n';end=b'# END OWNER V2 DERIVATION GUARD\n'
    assert raw.count(start)==raw.count(end)==1
    first,tail=raw.split(start,1);block,last=tail.split(end,1)
    guard_block=start+block+end
    assert c['guard_block']==dict(bytes=len(guard_block),sha256=sha(guard_block))
    raw=first+last
    constant_start=b'\n# BEGIN OWNER V2 CONTRACT\n';constant_end=b'# END OWNER V2 CONTRACT\n'
    assert raw.count(constant_start)==raw.count(constant_end)==1
    first,tail=raw.split(constant_start,1);block,last=tail.split(constant_end,1)
    expected=(b"HOST_CONTRACT = ROOT / 'compatibility/default-task-domain-owner-v2-host-contract.json'\n"+
        ('HOST_CONTRACT_SHA256 = '+repr(HOST_CONTRACT_SHA256)+'\n').encode())
    assert block==expected
    raw=first+last
    old=native.python_function_bytes(original,'source_paths').rstrip()
    new=old.replace(b'    return sorted',b'    verify_variant_derivation()\n    return sorted',1).replace(
        b'*MODEL_DEPENDENCIES})',b'*MODEL_DEPENDENCIES,HOST_CONTRACT})',1)
    assert c['source_paths_functions']==dict(original_sha256=sha(old),current_sha256=sha(new))
    assert raw.count(new)==1;raw=raw.replace(new,old,1)
    for row in c['literal_replacements']:
        old=row['before'].encode();new=row['after'].encode()
        assert raw.count(new)==1;raw=raw.replace(new,old,1)
    assert raw==original
    assert c['native_source_candidate']=='67a32464ec69cfbd04eec6e824f761d532beaa8a'
    return dict(original_host_sha256=sha(original),whole_file_inverse_projection=True,
        full_original_execution_and_replay_functions_unchanged=True,original_case_count=2381,
        fixed_v2_native_object=CALLER_SHA256,original_guard_bytes=64,subject_entries=0)
# END OWNER V2 DERIVATION GUARD
if __name__ == '__main__':
    main()
