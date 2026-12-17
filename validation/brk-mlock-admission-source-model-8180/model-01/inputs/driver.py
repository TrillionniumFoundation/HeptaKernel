#!/usr/bin/env python3
"""Interpret only the frozen, closed, read-only brk mlock admission source.

The original bounded source model is loaded from the same verified Python bytes.
HIA is parsed as data, never evaluated as Python. No composed VM, brk provider,
compiler, linker, native library or guest is loaded or executed by this driver.
"""
from pathlib import Path
from collections import Counter
import argparse
import ast
import gzip
import hashlib
import json
import struct
import sys
import time
import types

MASK = (1 << 64) - 1
START = 0x40008000
END = 0x40048000
EXPORT = 'native_disk_init_brk_mlock_admission'
CORE_SHA = 'df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b'
SOURCE_SHA = 'b54cf8f9f7eb9cbd5274148142648ec97f0afbc521fa56c691ed1fe7789de99b'
ABI_SHA = '51623703b770c346604c603e61ef713b698a11abdbcfb81dc9d04610e5e51914'
PROOF_SHA = '538a177557e73bb704874bcbcb1beffdc5b4a3804d92cd2a0102b21d7ac093fb'
PREFIX_SHA = '3fa2e76ea6a541789c3c86f0ba9499fc10a4f7ed55766eead25159fe870671cb'
PREFIX_CONSTANTS = ('MASK', 'START', 'END', 'DATA', 'PROFILE_WORDS')
PREFIX_FUNCTIONS = ('need', 'identity', 'json_bytes', 'word', 'put', 'fixture', 'oracle', 'cases')
STEP_LIMIT = 120000
DEPTH_LIMIT = 16


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def pretty_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def write_verified(path, raw):
    """An exception cannot leave this writer's unverified output behind."""
    created = False
    try:
        with path.open('xb') as stream:
            created = True
            stream.write(raw)
        path.chmod(0o600)
        need(path.read_bytes() == raw, 'exact output self-read: ' + str(path))
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise


def word(raw, offset):
    return struct.unpack_from('<Q', raw, offset)[0]


def put(raw, offset, value):
    struct.pack_into('<Q', raw, offset, value & MASK)


def prefix_namespace(raw):
    """Select only unchanged, independent integer/fixture definitions from080.

    In particular its main(), native/HIA execution path and old output writer
    are not selected. Every selected AST node is compiled without modification.
    """
    need(identity(raw)['sha256'] == PREFIX_SHA, 'fixed prefix-oracle bytes')
    tree = ast.parse(raw, filename='<fixed-08067895-prefix-oracle>')
    chosen, selected_names = [], []
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in PREFIX_CONSTANTS:
                chosen.append(node)
                selected_names.append(name)
        elif isinstance(node, ast.FunctionDef) and node.name in PREFIX_FUNCTIONS:
            chosen.append(node)
            selected_names.append(node.name)
    need(tuple(selected_names) == PREFIX_CONSTANTS + PREFIX_FUNCTIONS,
         'exact original prefix AST selection/order')
    selected = ast.Module(body=chosen, type_ignores=[])
    dump = ast.dump(selected, annotate_fields=True, include_attributes=False).encode()
    namespace = {'hashlib': hashlib, 'json': json, 'struct': struct}
    exec(compile(selected, '<unchanged-selected-08067895-AST>', 'exec'), namespace)
    need(namespace['MASK'] == MASK and namespace['START'] == START and namespace['END'] == END,
         'prefix scalar constants agree')
    binding = {'full_source': identity(raw), 'selected_ast_sha256': hashlib.sha256(dump).hexdigest(),
               'selected_nodes': selected_names, 'selected_node_count': len(chosen),
               'AST_modified': False, 'old_main_executed': False,
               'scope': 'Only fixed pure Python integer oracle and fixture functions; no HIA entry.'}
    return namespace, binding


def plan_words(context):
    """Independent integer transcription of the original sixteen-word plan.

    This creates ordinary fixture bytes. It does not invoke the HIA planner or
    certify ownership, placement, capacity, or a native planner's execution.
    Prefix admission must precede using this relation as an expected result.
    """
    magic, version, epoch, minimum, current, ceiling, arena_start, arena_end = struct.unpack_from('<8Q', context, 752)
    requested = word(context, 400)
    page_end = lambda value: ((value + 4095) & MASK) & 0xfffffffffffff000
    if requested == 0:
        decision = 0
    elif requested < minimum or requested > ceiling:
        decision = 4
    elif requested != current and epoch == MASK:
        decision = 4
    elif page_end(requested) == page_end(current):
        decision = 1
    elif page_end(requested) > page_end(current):
        decision = 2
    else:
        decision = 3
    target = current if decision in (0, 4) else requested
    old_end, new_end = page_end(current), page_end(target)
    span_start = 0 if old_end == new_end else min(old_end, new_end)
    span_bytes = 0 if old_end == new_end else (max(old_end, new_end) - min(old_end, new_end)) & MASK
    return (3544421220969695560, 1, requested, decision, target, old_end, new_end,
            span_start, span_bytes, span_bytes >> 12, epoch, minimum, current, ceiling, arena_start, arena_end)


def planned(context):
    result = bytearray(context)
    if len(result) >= 944:
        result[816:944] = struct.pack('<16Q', *plan_words(result))
    return bytes(result)


def expected(prefix, policy, context, cap):
    prefix_status, prefix_reason = prefix['oracle'](policy, context)
    info = {'prefix_status': prefix_status, 'prefix_reason': prefix_reason,
            'expected_plan_match_calls': 0, 'expected_mlock_scalar_calls': 0,
            'expected_mlock_budget_blocks': 0}
    if prefix_status:
        info['reason'] = 'prefix:' + prefix_reason
        return prefix_status, info
    words = plan_words(context)
    actual_words = struct.unpack_from('<16Q', context, 816)
    info.update(expected_plan_words=list(words), actual_plan_words=list(actual_words),
                expected_plan_match_calls=1, plan_decision=words[3])
    if actual_words != words:
        info.update(reason='complete-sixteen-word-plan-binding',
                    first_mismatched_word=next(n for n, pair in enumerate(zip(actual_words, words)) if pair[0] != pair[1]))
        return 138, info
    if words[3] != 2:
        info['reason'] = 'no-additional-mlock-check-for-non-growth'
        return 0, info
    locked, pages, soft = word(policy, 184), word(policy, 176), word(policy, 128)
    info.update(expected_mlock_scalar_calls=1, def_locked=locked, cap_ipc_lock=cap,
                admitted_span_bytes=words[8], admitted_span_pages=words[8] >> 12,
                locked_vm_pages=pages, memlock_soft_bytes=soft)
    if locked not in (0, 1) or cap not in (0, 1):
        info['reason'] = 'growth-Boolean-encoding-refusal'
        return 2, info
    if locked == 0:
        info['reason'] = 'growth-unlocked'
        return 0, info
    if cap == 1:
        info['reason'] = 'growth-authenticated-capability-Boolean'
        return 0, info
    summed = ((words[8] >> 12) + pages) & MASK
    limit_pages = soft >> 12
    info.update(expected_mlock_budget_blocks=1, wrapped_total_locked_pages=summed,
                memlock_limit_pages=limit_pages,
                page_addition_wrapped=((words[8] >> 12) + pages > MASK))
    allowed = summed <= limit_pages
    info['reason'] = 'growth-page-budget-allowed' if allowed else 'growth-page-budget-denied'
    return 0 if allowed else 2, info


def fixture(prefix, current=START, requested=START + 1, locked=1, locked_pages=0,
            memlock_soft=0, data_soft=MASK, byte_epoch=None):
    policy, context = prefix['fixture'](current=current, requested=requested,
                                        soft=data_soft, byte_epoch=byte_epoch, default_locked=locked)
    policy = bytearray(policy)
    put(policy, 128, memlock_soft)
    put(policy, 176, locked_pages)
    return bytes(policy), planned(context)


def cases(prefix):
    for name, policy, context, alias, category in prefix['cases']():
        yield ('prefix-' + name, policy, planned(context), 0, alias,
               'retained-prefix:' + category, {'retained_prefix_case': name})

    policy, context = fixture(prefix, memlock_soft=0, locked_pages=0)
    for index in range(16):
        for bit in range(64):
            changed = bytearray(context)
            put(changed, 816 + index * 8, word(changed, 816 + index * 8) ^ (1 << bit))
            yield (f'plan-word-{index:02d}-bit-{bit:02d}', policy, bytes(changed), 0, None,
                   'every-plan-word-every-bit', {'plan_mutation_word': index, 'plan_mutation_bit': bit})

    for pages in range(1, 65):
        requested = START + (pages - 1) * 4096 + 1
        for delta in (-1, 0, 1):
            p, c = fixture(prefix, requested=requested, locked_pages=13,
                           memlock_soft=(pages + 13) * 4096 + delta)
            yield (f'page-budget-pages-{pages:02d}-byte-delta-{delta}', p, c, 0, None,
                   'all-growth-spans-and-byte-rounding', {'growth_pages': pages, 'soft_byte_delta': delta})

    for pages in (1, 2, 63, 64):
        for locked_pages in (0, MASK, MASK - 1, MASK - 63, MASK - 64, MASK >> 12, 1 << 63):
            for soft in (0, 4095, 4096, MASK, MASK - 1, 1 << 63):
                p, c = fixture(prefix, requested=START + (pages - 1) * 4096 + 1,
                               locked_pages=locked_pages, memlock_soft=soft)
                yield (f'wrap-{pages}-{locked_pages}-{soft}', p, c, 0, None,
                       'u64-page-addition-and-high-limits', {'growth_pages': pages})

    caps = (0, 1, 2, 255, 1 << 32, 1 << 63, MASK)
    for cap in caps:
        for locked in (0, 1):
            for pages in (1, 64):
                for locked_pages in (0, MASK):
                    for soft in (0, MASK):
                        p, c = fixture(prefix, requested=START + (pages - 1) * 4096 + 1,
                                       locked=locked, locked_pages=locked_pages, memlock_soft=soft)
                        yield (f'cap-{cap}-locked-{locked}-pages-{pages}-owned-{locked_pages}-soft-{soft}',
                               p, c, cap, None, 'Boolean-capability-matrix', {'growth_pages': pages})

    nongrowth = [('same-page', START + 23, START + 24, None),
                 ('same-value', START + 23, START + 23, None),
                 ('shrink', START + 8193, START + 4097, None),
                 ('shrink-to-minimum', START + 8193, START, None),
                 ('absolute-ceiling-refusal', START + 23, END + 1, None),
                 ('epoch-exhaustion-same-page', START + 23, START + 24, MASK),
                 ('epoch-exhaustion-growth', START, START + 1, MASK),
                 ('raw-query-minimum-first', START + 23, 0, None)]
    for kind, current, requested, epoch in nongrowth:
        for cap in caps:
            for pages in (0, MASK):
                for soft in (0, MASK):
                    p, c = fixture(prefix, current=current, requested=requested, byte_epoch=epoch,
                                   locked_pages=pages, memlock_soft=soft)
                    yield (f'{kind}-cap-{cap}-pages-{pages}-soft-{soft}', p, c, cap, None,
                           'non-growth-and-query-do-not-call-mlock', {'non_growth_kind': kind})

    for current, requested, name in [(START + 4096, START + 4097, 'raw-delta-one-vs-page'),
                                     (START + 23, START + 4097, 'raw-delta4074-vs-page')]:
        for soft in (0, 4095, 4096):
            p, c = fixture(prefix, current=current, requested=requested, memlock_soft=soft)
            yield (f'{name}-soft-{soft}', p, c, 0, None, 'span-bytes-not-raw-delta-or-page-count', {})

    for name, data_soft, cap, bad_plan in [('data-before-plan-before-cap', 0, MASK, True),
                                          ('plan-before-invalid-cap', MASK, MASK, True),
                                          ('plan-before-budget-denied', MASK, 0, True)]:
        p, c = fixture(prefix, data_soft=data_soft, memlock_soft=0)
        changed = bytearray(c)
        if bad_plan:
            put(changed, 816 + 15 * 8, word(changed, 816 + 15 * 8) ^ (1 << 63))
        yield (name, p, bytes(changed), cap, None, 'new-admission-order-witnesses', {})

    for name, current, requested in [('finite-data-same-page-before-mlock', START + 23, START + 24),
                                     ('finite-data-shrink-before-mlock', START + 8193, START + 4097)]:
        p, c = fixture(prefix, current=current, requested=requested, data_soft=0, memlock_soft=MASK)
        yield (name, p, c, 1, None, 'raw-data-check-before-nongrowth-shortcut', {})

    for offset in (2048, 32768):
        for soft in (0, 4096):
            p, c = fixture(prefix, memlock_soft=soft)
            shared = bytearray(c)
            shared[offset:offset + len(p)] = p
            yield (f'growth-readonly-alias-{offset}-soft-{soft}', p, bytes(shared), 0, offset,
                   'growth-readonly-alias-contract', {})


def inventory(prefix):
    counts, categories, decisions = Counter(), Counter(), Counter()
    names = set()
    digest = hashlib.sha256()
    bits, growth_pages = set(), set()
    scalar = budget = aliases = base = 0
    for name, p, c, cap, alias, category, facts in cases(prefix):
        need(name not in names and type(cap) is int and 0 <= cap <= MASK, 'unique fixture and u64 cap')
        names.add(name)
        status, info = expected(prefix, p, c, cap)
        counts[str(status)] += 1
        categories[category] += 1
        if 'plan_decision' in info:
            decisions[str(info['plan_decision'])] += 1
        scalar += info['expected_mlock_scalar_calls']
        budget += info['expected_mlock_budget_blocks']
        aliases += alias is not None
        base += category.startswith('retained-prefix:')
        if 'plan_mutation_word' in facts:
            need(status == 138 and info['expected_mlock_scalar_calls'] == 0, 'plan mutation precedence')
            bits.add((facts['plan_mutation_word'], facts['plan_mutation_bit']))
        if category == 'all-growth-spans-and-byte-rounding':
            growth_pages.add(facts['growth_pages'])
        if category == 'non-growth-and-query-do-not-call-mlock':
            need(info['expected_mlock_scalar_calls'] == 0, 'non-growth oracle does not evaluate cap/budget')
        if alias is not None:
            need(c[alias:alias + len(p)] == p, 'complete alias fixture bytes')
        digest.update(json_bytes({'case': name, 'policy': identity(p), 'context': identity(c),
                                  'cap': cap, 'alias': alias, 'category': category, 'facts': facts,
                                  'expected_status': status, 'expectation': info}))
    need(base == 739 and bits == {(i, bit) for i in range(16) for bit in range(64)}
         and growth_pages == set(range(1, 65)), 'complete inherited/plan-bit/span inventory')
    need(set(counts) == {'0', '1', '2', '128', '129', '130', '131', '132', '133', '134', '135', '136', '137', '138'},
         'all closed-helper statuses in independent fixture inventory')
    return {'cases': len(names), 'retained_prefix_cases': base, 'expected_status_counts': dict(sorted(counts.items())),
            'category_counts': dict(sorted(categories.items())), 'plan_decision_counts_after_prefix': dict(sorted(decisions.items())),
            'expected_mlock_scalar_calls': scalar, 'expected_mlock_budget_blocks': budget,
            'readonly_alias_cases': aliases, 'plan_bit_cases': len(bits), 'growth_page_spans': sorted(growth_pages),
            'ordered_case_inventory_sha256': digest.hexdigest(), 'HIA_calls': 0}


def run_model(module, program, prefix, trace_path, planned_inventory, progress):
    calls = completed = scalar = budget = plan_calls = 0
    counts, categories, reasons, branches, decisions = Counter(), Counter(), Counter(), Counter(), Counter()
    steps_total = max_steps = max_depth = root_bytes = guards = 0
    decoded_hash, ordered = hashlib.sha256(), hashlib.sha256()
    decoded_bytes = 0
    names_seen, bits, observed_growth = set(), set(), set()
    with trace_path.open('xb') as raw_trace:
        with gzip.GzipFile(filename='', mode='wb', fileobj=raw_trace, mtime=0, compresslevel=9) as trace:
            for name, policy, context, cap, alias, category, facts in cases(prefix):
                need(name not in names_seen, 'unique model case')
                names_seen.add(name)
                status, info = expected(prefix, policy, context, cap)
                left, right = bytes(range(32)), bytes(range(255, 223, -1))
                if alias is None:
                    allocations = {'policy': bytearray(left + policy + right), 'context': bytearray(left + context + right)}
                    views = [module.View(allocations['policy'], 32, len(policy), False, 'policy'),
                             module.View(allocations['context'], 32, len(context), False, 'context')]
                    descriptors = [{'label': 'policy', 'storage': 'policy', 'start': 32, 'length': len(policy), 'mutable': False},
                                   {'label': 'context', 'storage': 'context', 'start': 32, 'length': len(context), 'mutable': False}]
                else:
                    need(context[alias:alias + len(policy)] == policy, 'ordinary alias root identity')
                    allocations = {'shared': bytearray(left + context + right)}
                    views = [module.View(allocations['shared'], 32 + alias, len(policy), False, 'policy'),
                             module.View(allocations['shared'], 32, len(context), False, 'context')]
                    descriptors = [{'label': 'policy', 'storage': 'shared', 'start': 32 + alias, 'length': len(policy), 'mutable': False},
                                   {'label': 'context', 'storage': 'shared', 'start': 32, 'length': len(context), 'mutable': False}]
                before = {key: bytes(value) for key, value in allocations.items()}
                machine = module.Machine(program, step_limit=STEP_LIMIT, depth_limit=DEPTH_LIMIT)
                calls += 1
                progress['attempted'] = calls
                try:
                    actual = machine.call_export(EXPORT, views + [cap])
                    receipt = machine.receipt()
                    need(actual == status, f'{name}: expected {status}, got {actual}')
                    need(receipt['buffer_byte_writes'] == {} and receipt['written_positions'] == {}
                         and receipt['operation_counts'].get('buffer.store', 0) == 0, 'zero stores')
                    need(receipt['loans_created'] == receipt['loans_ended'] == 0, 'zero loans')
                    need(all(bytes(allocations[key]) == old for key, old in before.items()), 'full allocations and guards unchanged')
                    got_scalar = receipt['function_entries'].get('native_linux_mlock_future_ok', 0)
                    got_budget = receipt['block_entries'].get('native_linux_mlock_future_ok.budget', 0)
                    got_plan = receipt['function_entries'].get('mlock_brk_match_plan', 0)
                    need(got_scalar == info['expected_mlock_scalar_calls']
                         and got_budget == info['expected_mlock_budget_blocks']
                         and got_plan == info['expected_plan_match_calls'], 'actual source call/branch ordering')
                except BaseException as error:
                    failure = {'case': name, 'status': 'FAILED', 'expected_status': status,
                               'expectation': info, 'cap_ipc_lock': cap, 'views': descriptors,
                               'allocations': {key: {'complete_before_hex': old.hex(), 'before': identity(old),
                                                     'after': identity(bytes(allocations[key])),
                                                     'complete_bytes_equal': bytes(allocations[key]) == old}
                                               for key, old in before.items()},
                               'receipt': machine.receipt(), 'error_type': type(error).__name__, 'error': str(error),
                               'attempted_model_calls': calls, 'completed_model_calls': completed}
                    trace.write(json_bytes(failure))
                    error.model_attempted_calls = calls
                    error.model_completed_calls = completed
                    raise
                completed += 1
                progress['completed'] = completed
                counts[str(actual)] += 1
                categories[category] += 1
                reasons[info['reason']] += 1
                branches.update(receipt['branch_counts'])
                scalar += got_scalar
                budget += got_budget
                plan_calls += got_plan
                steps_total += receipt['steps']
                max_steps = max(max_steps, receipt['steps'])
                max_depth = max(max_depth, receipt['maximum_call_depth'])
                root_bytes += sum(len(old) - 64 for old in before.values())
                guards += len(before) * 64
                if 'plan_decision' in info:
                    decisions[str(info['plan_decision'])] += 1
                if 'plan_mutation_word' in facts:
                    bits.add((facts['plan_mutation_word'], facts['plan_mutation_bit']))
                if category == 'all-growth-spans-and-byte-rounding':
                    observed_growth.add(facts['growth_pages'])
                ordered.update(json_bytes({'case': name, 'policy': identity(policy), 'context': identity(context),
                                           'cap': cap, 'alias': alias, 'category': category, 'facts': facts,
                                           'expected_status': status, 'expectation': info}))
                row = {'case': name, 'category': category, 'facts': facts, 'expectation': info,
                       'expected_status': status, 'actual_status': actual, 'cap_ipc_lock': cap,
                       'readonly_alias_offset': alias, 'views': descriptors,
                       'allocations': {key: {'complete_before_hex': old.hex(), 'before': identity(old),
                                             'after': identity(bytes(allocations[key])), 'complete_bytes_equal': True}
                                       for key, old in before.items()},
                       'receipt': receipt, 'ordinary_source_model_only': True}
                raw = json_bytes(row)
                trace.write(raw)
                decoded_hash.update(raw)
                decoded_bytes += len(raw)
                if completed % 128 == 0:
                    print(json.dumps({'completed_source_model_calls': completed, 'native_subject_entries': 0}), flush=True)
    trace_path.chmod(0o600)
    need(completed == calls == planned_inventory['cases'], 'complete model inventory')
    need(dict(sorted(counts.items())) == planned_inventory['expected_status_counts']
         and dict(sorted(categories.items())) == planned_inventory['category_counts']
         and scalar == planned_inventory['expected_mlock_scalar_calls']
         and budget == planned_inventory['expected_mlock_budget_blocks']
         and ordered.hexdigest() == planned_inventory['ordered_case_inventory_sha256'], 'model and fixture inventory exact agreement')
    need(len(bits) == 1024 and observed_growth == set(range(1, 65)), 'all plan bits and heap spans actually modeled')
    replay_hash, replay_bytes, replay_cases = hashlib.sha256(), 0, 0
    with gzip.open(trace_path, 'rb') as replay:
        for raw in replay:
            replay_hash.update(raw)
            replay_bytes += len(raw)
            row = json.loads(raw)
            need(row['actual_status'] == row['expected_status'], 'saved status readback')
            for entry in row['allocations'].values():
                complete = bytes.fromhex(entry['complete_before_hex'])
                need(identity(complete) == entry['before'] == entry['after']
                     and entry['complete_bytes_equal'] is True, 'full allocation readback')
            need(row['receipt']['buffer_byte_writes'] == {}
                 and row['receipt']['written_positions'] == {}, 'saved zero-write receipt')
            replay_cases += 1
    need(replay_hash.digest() == decoded_hash.digest() and replay_bytes == decoded_bytes
         and replay_cases == completed, 'complete gzip payload readback')
    return {'source_model_calls': calls, 'completed_model_calls': completed,
            'status_counts': dict(sorted(counts.items())), 'category_counts': dict(sorted(categories.items())),
            'reason_counts': dict(sorted(reasons.items())), 'branch_counts': dict(sorted(branches.items())),
            'plan_decision_counts_after_prefix': dict(sorted(decisions.items())),
            'observed_plan_match_calls': plan_calls, 'observed_mlock_scalar_calls': scalar,
            'observed_mlock_budget_blocks': budget, 'plan_bit_cases_executed': len(bits),
            'growth_page_spans_executed': sorted(observed_growth), 'steps_total': steps_total,
            'maximum_case_steps': max_steps, 'maximum_call_depth': max_depth,
            'per_call_step_limit': STEP_LIMIT, 'per_call_depth_limit': DEPTH_LIMIT,
            'complete_root_bytes_compared': root_bytes, 'redzone_bytes_compared': guards,
            'all_model_stores': 0, 'all_results_matched_independent_oracle': True,
            'ordered_case_inventory_sha256': ordered.hexdigest(),
            'full_trace': {'compressed': identity(trace_path.read_bytes()), 'decoded_bytes': decoded_bytes,
                           'decoded_sha256': decoded_hash.hexdigest(), 'cases': replay_cases,
                           'all_complete_allocations_read_back': True, 'HIA_calls_during_readback': 0}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--prefix-driver', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--prepare-only', action='store_true')
    args = parser.parse_args()
    need(not args.output.exists(), 'fresh output required')
    sources = {}

    def read(name, path, expected_sha=None):
        need(path.is_file() and not path.is_symlink(), 'ordinary fixed source file: ' + name)
        raw = path.read_bytes()
        if expected_sha is not None:
            need(identity(raw)['sha256'] == expected_sha, 'fixed input bytes: ' + name)
        sources[name] = {'path': str(path.resolve()), 'identity': identity(raw), 'raw': raw}
        return raw

    root = args.root
    core = read('source-model.py', root / 'inputs/tools/check_mm_policy_source_model.py', CORE_SHA)
    source = read('admission.hepta', root / 'generated/src/disk_init_brk_mlock_admission.hepta', SOURCE_SHA)
    abi = read('abi.json', root / 'generated/compatibility/disk-init-brk-mlock-admission-abi.json', ABI_SHA)
    proof = read('proof.json', root / 'generated/compatibility/disk-init-brk-mlock-admission-source-proof.json', PROOF_SHA)
    old = read('prefix-oracle-original-driver.py', args.prefix_driver, PREFIX_SHA)
    own = read('driver.py', Path(__file__))
    abi_data, proof_data = json.loads(abi), json.loads(proof)
    need(abi_data['source_sha256'] == SOURCE_SHA and proof_data['source'] == identity(source)
         and proof_data['abi'] == identity(abi), 'complete source/ABI/proof binding')
    need(abi_data['exports'] == [EXPORT] and abi_data['imports'] == []
         and abi_data['effects'] == ['read', 'trap'] and abi_data['machine_argument_words'] == 5
         and abi_data['result'] == 'u32', 'fixed closed read-only signature')
    args.output.mkdir(parents=True)
    started = time.monotonic()
    report = {'schema': 'heptakernel.brk-mlock-admission-source-model.v1', 'status': 'STARTED',
              'source': identity(source), 'model': identity(core), 'driver': identity(own),
              'native_subject_entries': 0, 'provider_entries': 0, 'provider_doubles': 0,
              'native_library_loads': 0, 'compiler_calls': 0, 'linker_calls': 0, 'guest_executions': 0,
              'actual_brk_plan_provider_calls': 0, 'plan_fixture_generation_is_python_integer_oracle': True,
              'VM_route_interpreted': False, 'runtime_activation': False, 'full_linux_acceptance': 'HOLD',
              'source_model_calls': 0}
    progress = {'attempted': 0, 'completed': 0}
    try:
        for name, entry in sources.items():
            path = args.output / 'inputs' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            write_verified(path, entry['raw'])
        prefix, prefix_binding = prefix_namespace(old)
        report['prefix_oracle_binding'] = prefix_binding
        prepared = inventory(prefix)
        report['prepared_inventory'] = prepared
        if args.prepare_only:
            report.update(status='PREPARED', model_core_loaded=False, source_model_calls=0,
                          scope='Independent ordinary fixture/oracle preparation only; HIA not parsed or interpreted.')
        else:
            module = types.ModuleType('_fixed_original_brk_mlock_model')
            module.__file__ = '<same-verified-17640f77-model-bytes>'
            sys.modules[module.__name__] = module
            exec(compile(core, module.__file__, 'exec'), module.__dict__)
            program = module.parse_program(source)
            need(program.exports == (EXPORT,) and len(program.functions) == 19,
                 'exact closed program export/function set')
            need(all(fn.effects <= {'read', 'trap'} for fn in program.functions.values()), 'read-only effects')
            need(all(ins.op != 'buffer.store' and not ins.op.startswith('borrow.') and ins.op != 'loan.end'
                     for fn in program.functions.values() for block in fn.blocks.values() for ins in block.body),
                 'closed source has no stores or loans')
            need(not any(name.endswith('_syscall') or name.endswith('_vm_frame') for name in program.functions),
                 'no VM/coordinator/provider entry in parsed program')
            result = run_model(module, program, prefix, args.output / 'cases.jsonl.gz', prepared, progress)
            report.update(result)
            report.update(status='PASS', model_core_loaded=True, source_structure=program.structure,
                          scope='Exact closed HIA source interpreted over ordinary allocated bytearrays only.')
        for name, entry in sources.items():
            need(Path(entry['path']).read_bytes() == entry['raw']
                 and (args.output / 'inputs' / name).read_bytes() == entry['raw'], 'source and snapshot final reread')
        report.update(fixed_inputs={name: {'path': row['path'], 'identity': row['identity']} for name, row in sources.items()},
                      sources_and_inputs_reread=True, seconds=round(time.monotonic() - started, 6),
                      limitations=[
                          'No compiled/native subject, real planner/provider, VM transaction, library, compiler, linker or guest was executed.',
                          'The composed candidate is not parsed/interpreted and has no provider double. Its ordering remains separately reviewed source evidence.',
                          'Status0 is no additional mlock denial; it does not make original planner refusal4 or a brk transaction successful.',
                          'Raw request0 is refused by the retained minimum gate before the original query plan could be inspected.',
                          'Fixtures do not establish Linux MAP_FIXED/get_unmapped_area placement, physical capacity, authentic task/credentials/limits, or MM ownership and locking.',
                          'Every-bit controls test copied plan words against the closed source relation; Python fixture generation is not a HIA planner execution receipt.',
                          'Only the closed helper is zero-store. The composed coordinator may already have written private receipt/plan scratch before this gate.',
                          'The original active brk path still bypasses these inactive candidates. No actual RLIMIT_DATA/MCL_FUTURE syscall blocker is declared closed.',
                          'The unchanged bounded interpreter is a source subset model, not native-machine or compiler/range-loan qualification.'])
        report['artifacts'] = {path.relative_to(args.output).as_posix(): identity(path.read_bytes())
                               for path in sorted(args.output.rglob('*')) if path.is_file()}
        raw_report = pretty_bytes(report)
        write_verified(args.output / 'report.json', raw_report)
    except BaseException as error:
        report.update(status='FAILED', error_type=type(error).__name__, error=str(error),
                      source_model_calls=progress['attempted'], completed_model_calls=progress['completed'],
                      seconds=round(time.monotonic() - started, 6))
        failure_path = args.output / 'report.json'
        if failure_path.exists():
            failure_path.unlink()
        write_verified(failure_path, pretty_bytes(report))
        raise
    print(json.dumps({'status': report['status'], 'source_model_calls': report['source_model_calls'],
                      'report': identity(raw_report), 'native_subject_entries': 0, 'provider_entries': 0}), flush=True)


if __name__ == '__main__':
    main()
