#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently check fixed saved accounting data; execute no HIA or driver.

The saved original-model observations are evidence, not native execution.
Only the standard library is imported. No project Python is loaded or run.
"""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

REPORT_SHA = 'e6f36f96043d1d5560cafe07dd8f13a05d70a9fe6cafa4ac5d2c5b87dc8c6d66'
DRIVER_SHA = '30856b87dc53ce0c25d06e760429f75dc5b4b984970dfd6e29b3fbdc8315bff0'
CORE_SHA = 'df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b'
MOD = 1 << 64
MASK = MOD - 1
SHADOW = 1 << 37
COUNTERS = ((0, 0, 0, 0), (MASK, MASK - 1, 1 << 63, (1 << 32) - 1), (17, 29, 41, 53))
DELTAS = (0, 1, MASK, MASK - 1, 1 << 63, (1 << 63) - 1)
SEQUENCE = ((2, 1), (4, 2), (256, MASK), (2 | SHADOW, 3),
            (4 | SHADOW, MASK - 1), (0, 1 << 63), (SHADOW, 0), (MASK, 1))
CATEGORY_COUNTS = {'all_flag_bits': 256, 'all_word_bits': 384,
                   'flag_delta_projection': 576, 'persistent_snapshot_sequence': 24,
                   'same_backing_disjoint': 16, 'shape': 153, 'zero_delta_full_write': 24}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def ident(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob_sha': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def load_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, 'duplicate JSON key')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def packed(words):
    return struct.pack('<' + 'Q' * len(words), *words)


def integer_oracle(observation, enabled):
    old = list(struct.unpack('<4Q', observation[:32]))
    flags = int.from_bytes(observation[32:40], 'little')
    delta = int.from_bytes(observation[40:48], 'little', signed=True)
    old[0] = (old[0] + delta) % MOD
    if flags & 4 and not flags & (2 | 256):
        column, decision = 1, 'exec'
    elif flags & (256 | (SHADOW if enabled else 0)):
        column, decision = 2, 'stack'
    elif flags & 2 and not flags & (8 | 256):
        column, decision = 3, 'data'
    else:
        column, decision = None, 'none'
    if column is not None:
        old[column] = (old[column] + delta) % MOD
    return packed(old), decision


def inspect_named_fixture(row, observation, output_before, sequences):
    name, category = row['case'], row['category']
    key = (row['profile'], row['sequence'])
    if category == 'flag_delta_projection':
        match = re.fullmatch(r'projection-(\d+)-counts-(\d+)-delta-(\d+)', name)
        need(match is not None, 'projection name')
        projection, ci, di = map(int, match.groups())
        need(projection < 32 and ci < 3 and di < 6, 'projection domain')
        flags = sum(1 << bit for at, bit in enumerate((1, 2, 3, 8, 37)) if projection & (1 << at))
        need(observation == packed((*COUNTERS[ci], flags, DELTAS[di])), 'projection fixture bytes')
    elif category == 'all_word_bits':
        match = re.fullmatch(r'word-(\d+)-bit-(\d+)', name)
        need(match is not None, 'word name')
        field, bit = map(int, match.groups())
        need(field < 6 and bit < 64, 'word domain')
        words = [17, 29, 41, 53, 2 | SHADOW, MASK]
        words[field] ^= 1 << bit
        need(observation == packed(words), 'word-bit fixture bytes')
    elif category == 'all_flag_bits':
        match = re.fullmatch(r'flag-baseline-(\d+)-toggle-(\d+)', name)
        need(match is not None, 'flag name')
        baseline, bit = map(int, match.groups())
        need(baseline < 4 and bit < 64, 'flag domain')
        flags = (0, 2, 4, 256)[baseline] ^ (1 << bit)
        need(observation == packed((MASK, 0, 1 << 63, (1 << 32) - 1, flags, MASK - 1)), 'flag fixture bytes')
    elif category == 'shape':
        match = re.fullmatch(r'shape-(\d+)-(\d+)', name)
        need(match is not None, 'shape name')
        ni, no = map(int, match.groups())
        need(ni in (0, 1, 7, 8, 31, 32, 39, 40, 47, 48, 49, 56, 64, 96)
             and no in (0, 1, 7, 8, 15, 16, 31, 32, 33, 40, 64)
             and (ni, no) != (48, 32), 'shape domain')
        need(observation == bytes((at * 37 + ni) & 255 for at in range(ni))
             and output_before == bytes((at * 53 + no) & 255 for at in range(no)), 'shape fixture bytes')
    elif category == 'zero_delta_full_write':
        match = re.fullmatch(r'zero-delta-(\d+)-output-(\d+)', name)
        need(match is not None, 'zero-delta name')
        fi, pi = map(int, match.groups())
        need(fi < 8 and pi < 3, 'zero-delta domain')
        flags = (0, 2, 4, 8, 256, SHADOW, 2 | SHADOW, 4 | SHADOW)[fi]
        need(observation == packed((17, 29, 41, 53, flags, 0))
             and output_before == (bytes(32), b'\xff' * 32, packed((17, 29, 41, 53)))[pi], 'zero fixture bytes')
    elif category == 'same_backing_disjoint':
        match = re.fullmatch(r'same-backing-(\d+)-(\d+)', name)
        need(match is not None, 'shared name')
        li, fi = map(int, match.groups())
        need(li < 4 and fi < 4, 'shared domain')
        need(row['layout'] == ('input-first-adjacent', 'input-first-gap', 'output-first-adjacent', 'output-first-gap')[li]
             and observation == packed((MASK, 0, 1 << 63, 17, (4 | SHADOW, 2 | SHADOW, 256, 0)[fi], MASK)), 'shared fixture bytes')
    elif category == 'persistent_snapshot_sequence':
        match = re.fullmatch(r'sequence-(\d+)-step-(\d+)', name)
        need(match is not None, 'sequence name')
        seed, step = map(int, match.groups())
        need(seed < 3 and step < 8 and row['sequence'] == seed and row['sequence_step'] == step,
             'sequence domain')
        if step == 0:
            need(key not in sequences, 'duplicate initial sequence')
            previous = packed(COUNTERS[seed])
        else:
            prior_step, previous = sequences[key]
            need(prior_step + 1 == step, 'sequence order')
        need(observation == previous + packed(SEQUENCE[step]), 'actual preceding output chained into observation')
    else:
        raise ValueError('unknown fixture category')
    if category != 'persistent_snapshot_sequence':
        need(row['sequence'] is None and row['sequence_step'] is None, 'unexpected sequence fields')


def expected_control(profile, decision):
    public = 'native_linux_vm_stat_account_' + profile.replace('-', '_')
    functions, blocks, branches = {public: 1}, {public + '.shape': 1}, {}
    if decision == 'shape':
        blocks[public + '.refused'] = 1
        branches[public + '.shape:false'] = 1
        return functions, blocks, branches
    functions.update(data_rlimit_read_word=6, data_rlimit_write_word=4, native_linux_is_exec_mapping=1)
    for fn, starts, loops, byte in [('data_rlimit_read_word', 6, 54, 48), ('data_rlimit_write_word', 4, 36, 32)]:
        blocks.update({fn + '.start': starts, fn + '.loop': loops, fn + '.byte': byte, fn + '.done': starts})
        branches.update({fn + '.loop:true': byte, fn + '.loop:false': starts})
    blocks.update({public + '.read_values': 1, public + '.publish': 1, 'native_linux_is_exec_mapping.begin': 1})
    branches[public + '.shape:true'] = 1
    is_exec = decision == 'exec'
    suffix = 'true' if is_exec else 'false'
    branches.update({'native_linux_is_exec_mapping.begin:' + suffix: 1, public + '.read_values:' + suffix: 1})
    blocks['native_linux_is_exec_mapping.' + ('matched' if is_exec else 'other')] = 1
    if is_exec:
        blocks[public + '.exec_update'] = 1
        return functions, blocks, branches
    blocks[public + '.stack_kind'] = 1
    branches[public + '.stack_kind:' + ('true' if decision == 'stack' else 'false')] = 1
    if decision == 'stack':
        blocks[public + '.stack_update'] = 1
        return functions, blocks, branches
    functions['native_linux_is_data_mapping'] = 1
    blocks.update({public + '.data_kind': 1, 'native_linux_is_data_mapping.begin': 1,
                   'native_linux_is_data_mapping.' + ('matched' if decision == 'data' else 'other'): 1})
    suffix = 'true' if decision == 'data' else 'false'
    branches.update({'native_linux_is_data_mapping.begin:' + suffix: 1, public + '.data_kind:' + suffix: 1})
    if decision == 'data':
        blocks[public + '.data_update'] = 1
    return functions, blocks, branches


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--model-directory', required=True, type=Path)
    ap.add_argument('--output', required=True, type=Path)
    args = ap.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and __debug__, 'use -I -S -B')
    root, output = args.model_directory.resolve(), args.output.absolute()
    need(not output.exists(), 'new review output required')
    ledger = {}
    def read(path, wanted=None):
        need(path.is_file() and not path.is_symlink(), 'regular input required')
        raw = path.read_bytes()
        identity = ident(raw)
        if wanted is not None:
            for key in ('bytes', 'sha256', 'git_blob_sha'):
                need(identity[key] == wanted[key], 'fixed input: ' + str(path))
        ledger[str(path)] = identity
        return raw
    original = read(root / 'report.json')
    need(ident(original)['sha256'] == REPORT_SHA, 'exact original report')
    report = load_json(original)
    need(report['status'] == 'SOURCE_MODEL_CHECKS_PASS' and report['schema'] == 'heptakernel.linux-vm-stat-account-source-model.v1', 'fixed complete original result')
    reviewer = read(Path(__file__).resolve())
    for row in report['inputs'].values():
        first = read(Path(row['path']), row)
        need(read(Path(row['retained']), row) == first, 'live and retained input bytes differ')
    need(report['inputs']['driver.py']['sha256'] == DRIVER_SHA
         and report['inputs']['source-model.py']['sha256'] == CORE_SHA, 'unchanged original driver/core')
    for name, row in report['artifacts'].items():
        rel = Path(name)
        need(not rel.is_absolute() and '..' not in rel.parts, 'safe retained artifact path')
        read(root / rel, row)
    need(set(report['artifacts']) == {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() and p.name != 'report.json'},
         'complete original artifact inventory')
    case_raw = read(root / 'cases.jsonl.gz', report['case_stream']['compressed'])
    stream = gzip.decompress(case_raw)
    need(len(stream) == report['case_stream']['decoded_bytes']
         and hashlib.sha256(stream).hexdigest() == report['case_stream']['decoded_sha256'], 'whole case stream')
    names, categories, statuses, decisions = set(), Counter(), Counter(), Counter()
    functions, branches, compared = Counter(), Counter(), Counter()
    sequences = {}
    total_steps = reads = writes = rows = 0
    peak_depth = peak_steps = shared_cases = sequence_calls = 0
    empty_hash = hashlib.sha256(b'').hexdigest()
    for line in stream.splitlines():
        row = load_json(line)
        profile = row['profile']
        need(profile in ('shadow-disabled', 'shadow-enabled'), 'known accounting profile')
        name = (profile, row['case'])
        need(name not in names, 'duplicate case')
        names.add(name)
        allocations = row['allocations']
        before, after = [], []
        for allocation in allocations:
            for when, target in [('before', before), ('after', after)]:
                value = bytes.fromhex(allocation[when + '_hex'])
                need(value.hex() == allocation[when + '_hex'] and ident(value) == allocation[when], 'complete allocation identity')
                target.append(value)
            need(len(before[-1]) == len(after[-1]), 'allocation length changed')
        need(len(row['roots']) == 2, 'two argument roots')
        inp, out = row['roots']
        need(inp['label'] == 'observation' and inp['mutable'] is False
             and out['label'] == 'output' and out['mutable'] is True, 'root roles')
        for view in (inp, out):
            need(all(type(view[k]) is int and view[k] >= 0 for k in ('backing', 'start', 'length'))
                 and view['backing'] < len(before), 'view integer range')
            need(view['start'] <= len(before[view['backing']]) - view['length'], 'view allocation range')
        if inp['backing'] == out['backing']:
            need(inp['start'] + inp['length'] <= out['start'] or out['start'] + out['length'] <= inp['start'], 'disjoint successful caller views')
            shared_cases += 1
        observation = before[inp['backing']][inp['start']:inp['start'] + inp['length']]
        output_before = before[out['backing']][out['start']:out['start'] + out['length']]
        inspect_named_fixture(row, observation, output_before, sequences)
        status = int((inp['length'], out['length']) != (48, 32))
        if status:
            expected, decision = output_before, 'shape'
        else:
            expected, decision = integer_oracle(observation, profile == 'shadow-enabled')
        need(row['actual_status'] == row['expected_status'] == status
             and row['decision'] == decision and bytes.fromhex(row['expected_output_hex']) == expected, 'independent C integer decision/output')
        expected_allocations = list(before)
        wanted_output = bytearray(before[out['backing']])
        wanted_output[out['start']:out['start'] + out['length']] = expected
        expected_allocations[out['backing']] = bytes(wanted_output)
        need(after == expected_allocations, 'all output/readonly/guard allocation bytes')
        metrics = {'complete_allocation_bytes_compared': sum(map(len, before)),
                   'readonly_bytes_compared': inp['length'], 'output_bytes_compared': out['length'],
                   'guard_bytes_compared': sum(map(len, before)) - inp['length'] - out['length']}
        need(all(row[k] == v for k, v in metrics.items()), 'complete byte accounting')
        compared.update(metrics)
        receipt = row['source_model']
        event_hash = hashlib.sha256()
        if status == 0:
            for pos, value in enumerate(observation):
                event_hash.update(f"read:observation:{inp['start'] + pos}:{value}\n".encode('ascii'))
            for pos, value in enumerate(expected):
                event_hash.update(f"write:output:{out['start'] + pos}:{value}\n".encode('ascii'))
        need(event_hash.hexdigest() == receipt['access_event_sha256'], 'ordered 48-read then 32-write event digest')
        need(receipt['buffer_byte_reads'] == ({} if status else {'observation': 48})
             and receipt['buffer_byte_writes'] == ({} if status else {'output': 32})
             and receipt['written_positions'] == ({} if status else {'output': list(range(out['start'], out['start'] + 32))}), 'complete reported access positions/counts')
        expected_functions, expected_blocks, expected_branches = expected_control(profile, decision)
        need(receipt['function_entries'] == expected_functions and receipt['block_entries'] == expected_blocks
             and receipt['branch_counts'] == expected_branches, 'independently reconstructed finite control observations')
        need(receipt['maximum_call_depth'] == (1 if status else 2)
             and receipt['loans_created'] == receipt['loans_ended'] == 0
             and receipt['call_depth_limit'] == 4 and receipt['step_limit'] == 10000
             and type(receipt['steps']) is int and 0 < receipt['steps'] <= 1435, 'original observation budgets')
        need(receipt['operation_counts'].get('buffer.load', 0) == (0 if status else 48)
             and receipt['operation_counts'].get('buffer.store', 0) == (0 if status else 32), 'reported load/store operations')
        total_steps += receipt['steps']
        peak_steps = max(peak_steps, receipt['steps'])
        peak_depth = max(peak_depth, receipt['maximum_call_depth'])
        reads += 0 if status else 48
        writes += 0 if status else 32
        categories[profile + ':' + row['category']] += 1
        statuses[profile + ':' + str(status)] += 1
        decisions[profile + ':' + decision] += 1
        functions.update({profile + ':' + k: v for k, v in receipt['function_entries'].items()})
        branches.update({profile + ':' + k: v for k, v in receipt['branch_counts'].items()})
        if row['sequence'] is not None:
            actual_output = after[out['backing']][out['start']:out['start'] + 32]
            sequences[(profile, row['sequence'])] = (row['sequence_step'], actual_output)
            sequence_calls += 1
        rows += 1
    need(rows == 2866 == report['case_stream']['rows'] == report['completed_compared_cases']
         == report['source_model_export_calls_started'] == report['source_model_export_returns'], 'all saved calls and returns')
    need(dict(categories) == {p + ':' + k: v for p in ('shadow-disabled', 'shadow-enabled') for k, v in CATEGORY_COUNTS.items()}
         == report['categories'], 'all fixture dimensions')
    for actual, name in ((statuses, 'statuses'), (decisions, 'decisions'), (functions, 'function_entries'),
                         (branches, 'branch_counts'), (compared, 'compared_bytes')):
        need(dict(actual) == report[name], 'complete summary: ' + name)
    need(total_steps == report['total_source_model_steps'] == 3650281 and peak_steps == report['maximum_case_steps'] == 1435
         and peak_depth == report['maximum_call_depth'] == 2 and reads == report['model_byte_reads'] == 122880
         and writes == report['model_byte_stores'] == 81920, 'retained step and access totals')
    need(len(sequences) == report['persistent_sequences'] == 6 and all(step == 7 for step, _ in sequences.values())
         and sequence_calls == report['persistent_sequence_calls'] == 48
         and shared_cases == report['positive_shared_backing_cases'] == 32, 'sequences and shared allocation totals')
    contract_raw = read(root / 'contract-checks.jsonl.gz', report['contract_stream']['compressed'])
    contract_stream = gzip.decompress(contract_raw)
    need(len(contract_stream) == report['contract_stream']['decoded_bytes']
         and hashlib.sha256(contract_stream).hexdigest() == report['contract_stream']['decoded_sha256'], 'complete contract stream')
    refused = set()
    for line in contract_stream.splitlines():
        row = load_json(line)
        key = (row['profile'], row['check'])
        need(key not in refused and row['profile'] in ('shadow-disabled', 'shadow-enabled'), 'unique alias refusal')
        refused.add(key)
        before, after = bytes.fromhex(row['before_hex']), bytes.fromhex(row['after_hex'])
        need(len(before) == 144 and before == after and ident(before) == row['before'] == row['after'], 'full unchanged refused allocation')
        inp, out = row['input_view'], row['output_view']
        need(inp == {'start': 32, 'length': 48} and out['length'] == 32 and out['start'] in (16, 32, 40, 64)
             and row['check'] == 'overlap-output-' + str(out['start'])
             and max(inp['start'], out['start']) < min(inp['start'] + 48, out['start'] + 32), 'strict overlap witness')
        need(row['kind'] == 'MODEL_CALLER_CONTRACT_REFUSAL_BEFORE_SOURCE_ENTRY'
             and row['component_return_observed'] is False and row['refusal'] == 'ContractRefusal'
             and row['reason'] == 'mutable view alias violates caller contract', 'pre-entry caller refusal')
        receipt = row['source_model']
        need(receipt['steps'] == receipt['maximum_call_depth'] == receipt['loans_created'] == receipt['loans_ended'] == 0
             and receipt['access_event_sha256'] == empty_hash
             and all(receipt[k] == {} for k in ('block_entries', 'branch_counts', 'buffer_byte_reads',
                                               'buffer_byte_writes', 'function_entries', 'operation_counts', 'written_positions')),
             'no source entry or accesses in contract refusal')
    need(len(refused) == 8 == report['contract_stream']['rows'] == report['model_contract_attempts']
         == report['model_contract_refusals'] and report['contract_stream']['source_entries'] == 0, 'complete contract refusal inventory')
    for path, expected in ledger.items():
        need(ident(Path(path).read_bytes()) == expected, 'final exact input reread')
    result = {'schema': 'heptakernel.linux-vm-stat-account-independent-saved-review.v1', 'status': 'PASS',
              'original_report': ident(original), 'reviewer': ident(reviewer), 'blocking_findings': [],
              'case_stream': report['case_stream'], 'contract_stream': report['contract_stream'],
              'complete_cases_reviewed': rows, 'pre_entry_contract_refusals_reviewed': len(refused),
              'independent_signed_delta_and_branch_priority': True,
              'named_fixture_bytes_and_complete_dimensions_reconstructed': True,
              'all_before_and_after_allocation_hashes_recomputed': True,
              'complete_allocation_and_guard_bytes_checked': dict(compared),
              'all_ordered_access_event_digests_recomputed': True,
              'event_read_bytes': reads, 'event_write_bytes': writes,
              'function_block_branch_counts_independently_reconstructed': True,
              'retained_model_steps_summed': total_steps, 'model_steps_independently_reexecuted': False,
              'persistent_sequences': len(sequences), 'persistent_sequence_calls': sequence_calls,
              'positive_shared_backing_cases': shared_cases,
              'input_files': ledger, 'all_inputs_final_byte_reread': True,
              'execution': {'new_HIA_calls': 0, 'driver_or_model_module_loads': 0, 'native_compiler_calls': 0,
                            'linker_calls': 0, 'subject_provider_library_guest_entries': 0},
              'limitations': ['This reviews saved original-model observations, not a new HIA or native run.',
                              'All source-model access hashes are reconstructed from the expected ordered reads and writes; the original model instrumentation remains trusted.',
                              'Recorded total step counts are summed and compared, not independently interpreted.',
                              'Complete guard bytes are compared before and after; their initial guard-pattern generator is not rerun.',
                              'No authentic MM, ownership, synchronization, actual running configuration, atomic publication or runtime qualification follows.']}
    output.mkdir(parents=True)
    destination = output / 'review.json'
    raw = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
    try:
        with destination.open('xb') as stream:
            stream.write(raw)
        need(destination.read_bytes() == raw, 'complete saved review reread')
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    print(json.dumps({'status': 'PASS', 'review': ident(raw), 'complete_cases': rows,
                      'alias_refusals': len(refused), 'new_HIA_calls': 0, 'input_paths': len(ledger)}))


if __name__ == '__main__':
    main()
