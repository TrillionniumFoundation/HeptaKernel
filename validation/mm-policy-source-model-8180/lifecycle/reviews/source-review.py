#!/usr/bin/env python3
"""Read-only identity, lineage and CFG review; no HIA instruction execution."""
from __future__ import annotations
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path('/tmp/heptakernel-8180/mm-policy-lifetime-work')
OUTPUT = Path('/tmp/heptakernel-8180/policy-source-model-work/reviews/lifecycle-static-review.json')
MANIFEST = {'bytes': 9621, 'sha256': '2851bacb876e500c56d844a24c2f6477044f1b64743b164ac6374693c2e3b2c0',
            'git_blob': '2ec831dfc3798d5872e924e0669ee8bd14c5b4aa'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def functions(raw):
    text = raw.decode('ascii')
    chunks = re.findall(r'^fn ([A-Za-z_][A-Za-z_0-9]*)\([^\n]*\n.*?^end\n', text, re.M | re.S)
    bodies = re.findall(r'^fn [A-Za-z_][A-Za-z_0-9]*\([^\n]*\n.*?^end\n', text, re.M | re.S)
    require(len(chunks) == len(bodies) == len(set(chunks)), 'unique function bodies')
    return dict(zip(chunks, bodies))


def block_rows(body):
    result = {}
    current = None
    for line in body.splitlines()[1:-1]:
        block = re.fullmatch(r'block (\w+)\(.*\)', line)
        if block:
            current = block[1]
            require(current not in result, 'unique block')
            result[current] = []
        else:
            require(current is not None and line.startswith('  '), 'instruction within block')
            result[current].append(line.strip())
    return result


def successors(lines):
    final = lines[-1]
    branch = re.fullmatch(r'branch \w+ (\w+)\([^)]*\) (\w+)\([^)]*\)', final)
    jump = re.fullmatch(r'jump (\w+)\([^)]*\)', final)
    if branch:
        return [branch[1], branch[2]]
    if jump:
        return [jump[1]]
    require(re.fullmatch(r'ret\(\w+\)', final) is not None, 'known terminator')
    return []


def calls(lines):
    return re.findall(r'"function":"(\w+)"', '\n'.join(lines))


def inverse_ledger(body):
    result = []
    current = None
    for line in body.splitlines():
        if line.startswith('fn '):
            require(line.startswith('fn mpl_ledger_valid(start_ledger:readbuf,start_prefix:u64)'), 'adapted entry')
            result.append(line.replace('fn mpl_ledger_valid(start_ledger:readbuf,start_prefix:u64)',
                                       'fn tw_ledger_valid(start_ledger:readbuf)'))
            continue
        block = re.fullmatch(r'block (\w+)\((.*)\)', line)
        if block:
            current = block[1]
            arguments = block[2]
            if arguments:
                suffix = ',' + current + '_prefix:u64'
                require(arguments.endswith(suffix), 'one prefix formal per retained ledger block')
                arguments = arguments[:-len(suffix)]
                require(arguments.endswith(':readbuf') and ',' not in arguments, 'retained sole ledger formal')
            result.append('block ' + current + '(' + arguments + ')')
            continue
        if '"function":"mpl_ledger_word"' in line or '"function":"mpl_ledger_zero"' in line:
            match = re.search(r'call\(([^)]*)\)', line)
            args = match[1].split(',')
            require(args[1] == current + '_prefix', 'fixed prefix is forwarded unchanged')
            args.pop(1)
            line = line[:match.start()] + 'call(' + ','.join(args) + ')' + line[match.end():]
            line = line.replace('"function":"mpl_ledger_word"', '"function":"tw_read"')
            line = line.replace('"function":"mpl_ledger_zero"', '"function":"tw_zero"')
        if line.lstrip().startswith(('branch ', 'jump ')):
            line = line.replace(',' + current + '_prefix)', ')')
        result.append(line)
    restored = '\n'.join(result) + '\n'
    require('_prefix' not in restored and 'mpl_ledger_' not in restored, 'all transport additions removed')
    return restored


def symbolic_linear(lines):
    """Form expression trees from a straight-line block; never execute source."""
    expressions = {}
    comparisons = []
    call_records = []
    terminal = None
    for line in lines:
        instruction = re.fullmatch(r'(\w+):(\w+) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?', line)
        if instruction:
            name, _, op, args, attributes = instruction.groups()
            args = tuple(expressions.get(arg, ('input', arg)) for arg in args.split(',') if arg)
            attributes = json.loads(attributes) if attributes else {}
            if op == 'const':
                value = ('const', attributes['value'])
            elif op == 'call':
                value = ('call', attributes['function'], args)
                call_records.append(value)
            else:
                value = (op, args)
                if op.startswith('compare.'):
                    comparisons.append(value)
            expressions[name] = value
        else:
            terminal = line
    return expressions, comparisons, call_records, terminal


def read_expression(root, offset):
    return ('call', 'tw_read', (('input', root), ('const', offset)))


def review():
    require(sys.flags.isolated == 1, 'run with -I')
    own_path = Path(__file__).resolve()
    own_raw = own_path.read_bytes()
    manifest_raw = (ROOT / 'blob-receipts.json').read_bytes()
    require(identity(manifest_raw) == MANIFEST, 'frozen source manifest')
    manifest = json.loads(manifest_raw)
    all_inputs = {}
    for group in ('files', 'dependencies'):
        for name, pin in manifest[group].items():
            raw = (ROOT / name).read_bytes()
            require(identity(raw) == {key: pin[key] for key in ('bytes', 'sha256', 'git_blob')}, 'input identity: ' + name)
            all_inputs[name] = raw
    source = all_inputs['src/task_mm_policy_lifetime.hepta']
    abi = json.loads(all_inputs['compatibility/task-mm-policy-lifetime-abi.json'])
    proof = json.loads(all_inputs['compatibility/task-mm-policy-lifetime-static-proof.json'])
    author = ast.parse(all_inputs['tools/author_task_mm_policy_lifetime.py'])
    author_pins = [node.value for node in author.body if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == 'PINS' for target in node.targets)]
    require(len(author_pins) == 1, 'author pin declaration')
    pins = ast.literal_eval(author_pins[0])
    require({name: dict(zip(('bytes', 'sha256', 'git_blob'), pin)) for name, pin in pins.items()} == manifest['dependencies'], 'author pins match manifest')
    require(abi['dependencies'] == proof['dependencies'] == manifest['dependencies'], 'ABI/proof dependency closure')
    require(abi['source_sha256'] == proof['source_sha256'] == identity(source)['sha256'], 'source binding')
    require(abi['source_bytes'] == proof['source_bytes'] == len(source), 'source byte counts')
    require(proof['abi_sha256'] == identity(all_inputs['compatibility/task-mm-policy-lifetime-abi.json'])['sha256'], 'proof ABI binding')
    require(not abi['imports'] and b'\nimport' not in source and b'buffer.borrow' not in source and b'buffer.end_borrow' not in source, 'no imports or range loans')
    require(source.endswith(b'\n') and all(line.strip() for line in source.splitlines()), 'canonical nonblank HIA text')
    bodies = functions(source)
    copied = {}
    for name, row in proof['copied_functions'].items():
        original = functions(all_inputs[row['source']])[name]
        require(bodies[name] == original, 'retained helper bytes: ' + name)
        actual = identity(original.encode('ascii'))
        require(actual == {key: row[key] for key in actual}, 'retained helper identity: ' + name)
        copied[name] = actual
    require(len(copied) == 8, 'eight unchanged helpers')
    original_validator = functions(all_inputs['src/task_terminal_wait.hepta'])['tw_ledger_valid']
    restored = inverse_ledger(bodies['mpl_ledger_valid'])
    require(restored == original_validator, 'inverse ledger transport matches all original bytes')
    blocks = {name: block_rows(body) for name, body in bodies.items()}
    graph = {name: calls(body.splitlines()) for name, body in bodies.items()}
    require(graph == proof['static_inventory']['call_graph'], 'complete local call graph')
    require(all(target in bodies for targets in graph.values() for target in targets), 'all calls internal')
    def acyclic(name, trail):
        require(name not in trail, 'acyclic internal calls')
        for child in graph[name]:
            acyclic(child, trail | {name})
    for name in bodies:
        acyclic(name, set())
    writers = {name for name, body in bodies.items() if 'buffer.store(' in body}
    leaf_writers = sorted(writers)
    require(leaf_writers == ['mpl_copy_proposed', 'tw_write'], 'only two store-capable leaves')
    while True:
        before = set(writers)
        writers.update(name for name, targets in graph.items() if any(target in writers for target in targets))
        if writers == before:
            break
    exports = [row['name'] for row in abi['exports']]
    expected_exports = ['native_task_mm_policy_init', 'native_task_mm_policy_replace', 'native_task_mm_policy_invalidate']
    require(exports == expected_exports, 'exact three exports')
    commit_reviews = {}
    for name in exports:
        current = blocks[name]
        edges = {block: successors(lines) for block, lines in current.items()}
        require(all(target in current for targets in edges.values() for target in targets), 'known block destinations')
        predecessors = {block: set() for block in current}
        for parent, children in edges.items():
            for child in children:
                predecessors[child].add(parent)
        dominators = {block: ({'start'} if block == 'start' else set(current)) for block in current}
        while True:
            old = {block: set(value) for block, value in dominators.items()}
            for block in current:
                if block != 'start':
                    require(predecessors[block], 'no unreachable public block')
                    dominators[block] = {block} | set.intersection(*(dominators[parent] for parent in predecessors[block]))
            if old == dominators:
                break
        writing_blocks = {block: [target for target in calls(lines) if target in writers]
                          for block, lines in current.items() if any(target in writers for target in calls(lines))}
        require(set(writing_blocks) == {'commit'}, 'all transitive write calls confined to commit')
        claimed = proof['public_commit_boundaries'][name]
        require(sorted(dominators['commit']) == claimed['actual_commit_dominators'], 'public commit dominators')
        require(sorted(predecessors['commit']) == claimed['commit_predecessors'], 'commit predecessor')
        require(writing_blocks['commit'] == claimed['write_capable_calls'], 'exact write call order')
        require(not successors(current['commit']) and current['commit'][-2].endswith('const() {"value":0}'), 'commit returns success without post-write refusal')
        require(not calls(current['start']) and all('buffer.load' not in line and 'buffer.store' not in line for line in current['start']), 'shape before reads')
        commit_reviews[name] = {'dominators': sorted(dominators['commit']), 'write_calls': writing_blocks['commit'],
                                'first_shape_block_has_no_memory_access': True, 'no_post_write_status_refusal': True}
    continuity = blocks['mpl_payload_continuity']
    equal_offsets = list(range(0, 48, 8)) + [48 + value for value in (0, 8, 24, 40, 48, 56)]
    expected_pairs = [('compare.eq', (read_expression('start_proposed', 128 + at), read_expression('start_expected', 160 + at))) for at in equal_offsets]
    require(symbolic_linear(continuity['start'])[1] == expected_pairs, 'exact ELF48 and six fixed brk words')
    monotonic_offsets = [64, 144, 152, 160]
    expected_pairs = [('compare.ge', (read_expression('epochs_proposed', 128 + at), read_expression('epochs_expected', 160 + at))) for at in monotonic_offsets]
    require(symbolic_linear(continuity['epochs'])[1] == expected_pairs, 'exact four nondecreasing epochs')
    require(symbolic_linear(continuity['brk_epoch'])[1] == [('compare.eq', (read_expression('brk_epoch_proposed', 192), read_expression('brk_epoch_expected', 224)))], 'byte epoch equality')
    require(successors(continuity['brk_epoch']) == ['same_brk', 'yes'], 'equal byte epoch selects full brk comparison')
    expected_pairs = [('compare.eq', (read_expression('same_brk_proposed', 176 + at), read_expression('same_brk_expected', 208 + at))) for at in range(0, 64, 8)]
    require(symbolic_linear(continuity['same_brk'])[1] == expected_pairs, 'all eight brk words when epoch equal')
    for name in exports[1:]:
        expected_root = 'headroom_expected'
        require(symbolic_linear(blocks[name]['headroom'])[1] == [('compare.lt', (read_expression(expected_root, 24), ('const', (1 << 64) - 1)))], 'full-u64 exhaustion before write')
        require(successors(blocks[name]['headroom']) == ['commit', 'exhausted'], 'exhaustion order')
    observed_counts = {'functions': len(bodies), 'blocks': sum(map(len, blocks.values())),
                       'value_instructions': sum(len(re.findall(r'^  (?:\w+:\w+|_) = ', body, re.M)) for body in bodies.values()),
                       'terminators': sum(len(rows) for rows in blocks.values()),
                       'total_instructions': sum(sum(len(lines) for lines in rows.values()) for rows in blocks.values()),
                       'local_call_sites': sum(map(len, graph.values())),
                       'buffer_load_sites': source.count(b'buffer.load('), 'buffer_store_sites': source.count(b'buffer.store('),
                       'typed_cfg_edges': sum(len(successors(lines)) for rows in blocks.values() for lines in rows.values())}
    require(observed_counts == abi['source_structure'] == proof['static_inventory']['counts'], 'exact complete source inventory')
    ops = Counter(re.findall(rb'^  (?:\w+:\w+|_) = ([\w.]+)\(', source, re.M))
    require({op.decode(): count for op, count in ops.items()} == abi['operators'] == proof['static_inventory']['operator_counts'], 'exact source operators')
    for key in ('task_or_mm_authority_established', 'live_snapshot_coherence_established', 'kernel_lifetime_or_synchronization_implemented', 'runtime_activation'):
        require(abi['scope'][key] is False and proof['scope'][key] is False, 'explicit unqualified authority/runtime boundary')
    require(abi['record']['zero_or_tombstone_rebind_operation'] is False, 'no reset/rebind claim')
    require(abi['alias_contract']['shared_read_views_may_alias'] is True and abi['alias_contract']['mutable_current_disjoint_from_every_live_read_view'] is True, 'read sharing and mutable separation')
    require(abi['alias_contract']['writes_are_atomic'] is False and abi['alias_contract']['compare_is_atomic_compare_exchange'] is False, 'sequential byte contract')
    for name, raw in all_inputs.items():
        require((ROOT / name).read_bytes() == raw, 'final input byte reread')
    require((ROOT / 'blob-receipts.json').read_bytes() == manifest_raw and own_path.read_bytes() == own_raw, 'manifest/reviewer byte reread')
    result = {
        'schema': 'heptakernel.task-mm-policy-lifetime-independent-source-review.v1', 'status': 'PASS',
        'reviewer_role': 'independent hia_toolchain_audit; neither lifecycle author nor payload author',
        'review_method': 'Manual full source/ABI contract review plus read-only hashes, AST, byte lineage, CFG and straight-line expression reconstruction. No author or HIA interpreter imported or executed by this review.',
        'review_program': {'path': str(own_path), **identity(own_raw)}, 'frozen_source_manifest': MANIFEST,
        'source_inputs': {name: identity(raw) for name, raw in sorted(all_inputs.items())},
        'dependency_count': len(manifest['dependencies']), 'frozen_component_files': len(manifest['files']),
        'author_AST_parses': True, 'author_pins_equal_ABI_proof_and_manifest': True,
        'source_inventory': observed_counts, 'copied_eight_helpers_byte_identical': copied,
        'adapted_ledger_inverse_full_bytes_equal_original': True,
        'original_ledger_validator': identity(original_validator.encode()), 'adapted_ledger_validator': identity(bodies['mpl_ledger_valid'].encode()),
        'public_commit_checks': commit_reviews, 'store_capable_leaf_functions': leaf_writers,
        'continuity_expression_checks': {'equal_payload_offsets': equal_offsets, 'nondecreasing_payload_offsets': monotonic_offsets,
                                         'same_byte_epoch_checks_all_64_brk_bytes': True, 'full_u64_local_MAX_gate_before_commit': True},
        'manual_review_findings': [
            'Exact root lengths precede every data read; all private payload bounds lie inside their full320/352 roots.',
            'All ordinary refusal paths precede any target store. Public commits have no later status-bearing refusal.',
            'init copies320 bytes then publishes four header words with magic last; it writes each destination byte exactly once.',
            'replace copies320 bytes plus generation24..31; invalidate writes only state16..23 and generation24..31.',
            'Full352 comparison binds saved bytes only under external stability and exclusion; it is not atomic synchronization.',
            'The retained ledger requires a positive parent PID and distinct positive child PID, so this is a live-child metadata protocol. Parent0/child1 and parent1/child1 cannot be admitted by the preserved validator.',
            'Unchanged payload still consumes association generation; MAX refuses both replace and invalidate.',
            'Equal brk byte epoch requires identical brk64. Advancing byte epoch without mapping epochs remains representable.',
            'No code authenticates the current task/MM, creates a lifetime reference, acquires a guard, produces limits/locked facts or enables a runtime route.'
        ],
        'required_external_preconditions': ['resident stable read roots', 'exclusive mutable current disjoint from live read roots and active frames',
                                          'real authenticated task/MM lifetime and guard', 'same-MM provenance for complete ELF/brk/limits/VM/lock observations',
                                          'no external zero/reset/reuse with stale references', 'real permission and resource producers'],
        'executions_by_this_review': {'author_invocations': 0, 'hia_source_model_calls': 0, 'native_subject_entries': 0,
                                     'native_compilers': 0, 'linkers': 0, 'native_library_loads': 0, 'guest_runs': 0},
        'native_or_runtime_qualification': False, 'whole_linux_acceptance': 'HOLD', 'all_input_bytes_reread': True,
        'remaining_findings': []}
    raw = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    require(not OUTPUT.exists(), 'fresh review output')
    with OUTPUT.open('xb') as stream:
        stream.write(raw)
    if OUTPUT.read_bytes() != raw:
        OUTPUT.unlink()
        raise ValueError('review output exact-byte reread failed')
    print(json.dumps({'status': result['status'], 'source_inventory': observed_counts, 'output': str(OUTPUT), **identity(raw)}, sort_keys=True))


if __name__ == '__main__':
    review()
