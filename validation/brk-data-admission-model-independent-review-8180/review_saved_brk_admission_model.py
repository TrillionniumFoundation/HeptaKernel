#!/usr/bin/env python3
"""Read-only audit of saved brk admission bytes; no model/code imports or execution.

This script reads the two drivers as AST and the original saved trace as data.
Its integer oracle and declared-case enumeration do not execute HIA, an author,
a driver, a compiler, a linker, a library, or a provider.
"""
from pathlib import Path
from collections import Counter
import ast
import base64
import gzip
import hashlib
import json
import re
import struct
import sys

ROOT = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
WORK = ROOT / 'brk-admission-source-work'
DEST = ROOT / 'independent-brk-admission-model-review'
MAX = (1 << 64) - 1
BASE, END, DATA = 0x40008000, 0x40048000, 0x40004000
PINS = {
    'model-01/report.json': '51c71f2c2a36a71465b7284d4f482a05008e8612',
    'model-01/cases.jsonl.gz': '45e0d530fd71741f5417c0f08403b1db847cfeae',
    'model-01/inputs/driver.py': '0806789525a18f522a9d1ee62b5c33a820eb420c',
    'tools/check_disk_init_brk_data_admission_source.py': '57e2d711bb81b7c7747cf8945f37c9fe4926c58b',
    'model-01/inputs/source-model.py': '17640f77dd5ccaeb1a67042ca2006145cf1b286d',
    'model-01/inputs/admission.hepta': '5475f38c9feb2a88aeb4843bc3d260ecaa99e7f7',
    'model-01/inputs/abi.json': '3a9d710fa16991599f6df175227d35fece71c58e',
    'model-01/inputs/proof.json': 'b9d2d69bc7b30777f16b6ee7c5e1906b992e5c1b',
    'receipt-io-01/report.json': '2f470ba26f68a673582b2d794f07f17bad2ec4bb',
    'tools/check_brk_admission_receipt_io.py': 'c8a43bcf2902e4d3ea55a8944a113dee5ed3c169',
    'model-01-cases.jsonl.gz.base64': 'be5a841ea93173b53118771f01fa2e9965024036',
}
PROFILE = {
    0: int.from_bytes(b'HKVMC002', 'little'), 8: 2, 184: 752,
    192: 8736, 200: 16928, 208: 2048, 216: 24576,
    224: BASE, 232: END, 240: 5184, 248: 0,
    256: int.from_bytes(b'HKVMR002', 'little'), 264: 2, 376: 0,
}
SEEN = {}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def read(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), 'ordinary input: ' + str(path))
    raw = path.read_bytes()
    ident = identity(raw)
    if str(path) in SEEN:
        require(SEEN[str(path)] == ident, 'stable input identity: ' + str(path))
    SEEN[str(path)] = ident
    return raw


def u64(raw, offset):
    return int.from_bytes(raw[offset:offset + 8], 'little')


def words_patch(raw, changes):
    data = bytearray(raw)
    for offset, value in changes:
        data[offset:offset + 8] = (value % (1 << 64)).to_bytes(8, 'little')
    return bytes(data)


def independent_decision(policy, context):
    # The fixed record fields and precedence were checked against the HIA in
    # the separate source review. No source interpreter is used here.
    if (len(policy), len(context)) != (192, 40960):
        return 128, 'root-shape'
    values = [u64(policy, i) for i in range(0, 192, 8)]
    emagic, eversion, data_start, data_end, break_start, memory_end = values[:6]
    if (emagic, eversion, data_start, break_start, memory_end) != (3549752701481208136, 1, DATA, BASE, BASE) or not DATA <= data_end <= BASE:
        return 133, 'ELF-accounting-format'
    bmagic, bversion, byte_generation, minimum, current, ceiling, floor, limit = values[6:14]
    geometry = (bmagic == 3544415723411556680 and bversion == 1 and byte_generation != 0
                and floor % 4096 == 0 and limit % 4096 == 0
                and 4096 <= floor < limit <= (1 << 47) - 4096
                and limit - floor <= 64 * 4096
                and floor <= minimum <= current <= ceiling <= limit
                and (minimum, floor, limit) == (BASE, BASE, END))
    if not geometry:
        return 129, 'brk-state-format'
    data_soft, data_hard, lock_soft, lock_hard = values[14:18]
    if not (data_soft <= data_hard and lock_soft <= lock_hard):
        return 130, 'limit-pair-format'
    total_epoch, anon_epoch, heap_epoch, parity, locked_pages, default_locked = values[18:]
    relation = anon_epoch + heap_epoch - 1
    if not (anon_epoch >= 1 and heap_epoch >= 1 and relation <= MAX
            and total_epoch == relation and parity == ((anon_epoch - 1) & 1)
            and heap_epoch <= byte_generation and (heap_epoch != 1 or current == BASE)):
        return 131, 'mapping-epoch-format'
    if default_locked > 1:
        return 132, 'locking-format-only'
    if any(u64(context, offset) != expected for offset, expected in PROFILE.items()):
        return 135, 'v2-context-projection'
    if u64(context, 384):
        return 136, 'normalized-phase'
    if u64(context, 392) != 12:
        return 137, 'normalized-number'
    if policy[48:112] != context[752:816]:
        return 134, 'complete-brk-state-binding'
    span = current - break_start
    pages = span // 4096 + (1 if span % 4096 else 0)
    expected_projection = {360: total_epoch, 272: anon_epoch, 8208: anon_epoch,
                           8752: heap_epoch, 280: parity, 368: pages}
    if any(u64(context, offset) != value for offset, value in expected_projection.items()):
        return 134, 'current-mapping-projection-binding'
    request = u64(context, 400)
    if request < minimum:
        return 1, 'raw-minimum'
    # Linux's u64 subtraction/addition wraps. This is raw-byte arithmetic;
    # neither current-page equivalence nor shrink is an earlier exemption.
    used = (request - break_start + data_end - data_start) % (1 << 64)
    if data_soft < MAX and used > data_soft:
        return 1, 'finite-data-bytes'
    return 0, 'raw-preflight-admitted'


def expected_roots(current=BASE + 23, data_end=DATA + 0x123, soft=MAX,
                   request=None, anon=5, heap=None, byte_epoch=None, locked=0):
    heap = (1 if current == BASE else 2) if heap is None else heap
    byte_epoch = max(3, heap) if byte_epoch is None else byte_epoch
    total, parity = (anon + heap - 1) & MAX, (anon - 1) & 1
    p = b''.join((v & MAX).to_bytes(8, 'little') for v in [
        3549752701481208136, 1, DATA, data_end, BASE, BASE,
        3544415723411556680, 1, byte_epoch, BASE, current, END, BASE, END,
        soft, MAX, MAX, MAX, total, anon, heap, parity, 0, locked])
    pairs = list(PROFILE.items()) + [(272, anon), (280, parity), (360, total),
        (368, (current - BASE + 4095) // 4096), (384, 0), (392, 12),
        (400, current + 1 if request is None else request),
        (8192, int.from_bytes(b'HKVM0001', 'little')), (8200, 1), (8208, anon), (8216, 64),
        (8736, int.from_bytes(b'HKVM0001', 'little')), (8744, 1), (8752, heap), (8760, 64)]
    c = bytearray(words_patch(bytes(40960), pairs))
    c[752:816] = p[48:112]
    return p, bytes(c)


def expected_cases():
    # A review-only expansion of the declared finite input inventory.
    index = 0
    for delta in (0, 23, 4096):
        for initialized_bytes in (0, 291, 16384):
            cur = BASE + delta
            requests = {0, BASE - 1, BASE, BASE + 1, cur - 1, cur, cur + 1,
                        BASE + 4096, END, END + 1, 1 << 63, MAX}
            for request in sorted(requests):
                use = (request - BASE + initialized_bytes) % (1 << 64)
                for soft in sorted({0, max(0, use - 1), use, min(MAX, use + 1), MAX - 1, MAX}):
                    p, c = expected_roots(current=cur, data_end=DATA + initialized_bytes, soft=soft, request=request)
                    yield f'numeric-{index:04d}', p, c, None, 'raw-numeric-boundary'
                    index += 1
    p, c = expected_roots()
    for index in range(24):
        for bit in (0, 63):
            yield f'payload-word-{index:02d}-bit-{bit}', words_patch(p, [(index * 8, u64(p, index * 8) ^ (1 << bit))]), c, None, 'every-payload-field'
    for offset in range(64):
        cc = bytearray(c); cc[752 + offset] ^= 1
        yield f'brk-byte-stale-{offset:02d}', p, bytes(cc), None, 'every-brk-state-byte'
    for offset in (360, 272, 8208, 8752, 280, 368):
        for bit in (0, 63):
            yield f'projection-{offset}-bit-{bit}', p, words_patch(c, [(offset, u64(c, offset) ^ (1 << bit))]), None, 'mapping-projection'
    for offset in PROFILE:
        yield f'context-profile-{offset}', p, words_patch(c, [(offset, u64(c, offset) ^ 1)]), None, 'every-context-marker'
    for offset in (384, 392):
        for value in (1, 2, 1 << 32, MAX):
            yield f'request-{offset}-{value}', p, words_patch(c, [(offset, value)]), None, 'full-u64-request-fields'
    yield 'number-high-bits-not-masked', p, words_patch(c, [(392, (1 << 32) | 12)]), None, 'full-u64-request-fields'
    for offset in range(408, 448, 8):
        yield f'unused-argument-{offset}', p, words_patch(c, [(offset, MAX)]), None, 'unused-brk-arguments'
    for n in (0, 1, 191, 193):
        yield f'payload-size-{n}', (p + bytes([165]) * 193)[:n], c, None, 'exact-root-shape'
    for n in (0, 1, 40959, 40961):
        yield f'context-size-{n}', p, (c + bytes([165]))[:n], None, 'exact-root-shape'
    for name, anon, heap, epoch, current in [
        ('max-anonymous-empty-heap', MAX, 1, MAX, BASE),
        ('max-heap', 1, MAX, MAX, BASE + 23),
        ('mapping-addition-overflow', 2, MAX, MAX, BASE + 23),
        ('heap-generation-zero', 5, 0, 3, BASE + 23),
        ('anonymous-generation-zero', 0, 2, 3, BASE + 23),
        ('heap-ahead-of-byte-epoch', 5, 4, 3, BASE + 23),
        ('initial-heap-nonempty', 5, 1, 3, BASE + 23)]:
        pp, cc = expected_roots(current=current, anon=anon, heap=heap, byte_epoch=epoch)
        yield name, pp, cc, None, 'epoch-boundary'
    for locked in (0, 1):
        pp, cc = expected_roots(locked=locked)
        yield f'locking-facts-do-not-add-mlock-check-{locked}', words_patch(pp, [(176, MAX)]), cc, None, 'scope-boundary'
    for name, dp, dc in [
        ('ELF-before-brk', [(0, 0), (48, 0)], []),
        ('brk-before-limits', [(48, 0), (112, 1), (120, 0)], []),
        ('limits-before-epoch', [(112, 1), (120, 0), (160, 0)], []),
        ('epoch-before-locking', [(160, 0), (184, 2)], []),
        ('format-before-context', [(184, 2)], [(0, 0)]),
        ('context-before-phase', [], [(0, 0), (384, 1)]),
        ('phase-before-number', [], [(384, 1), (392, 0)]),
        ('number-before-stale', [], [(392, 0), (784, BASE)]),
        ('stale-before-numeric', [(112, 0)], [(784, BASE), (400, MAX)])]:
        yield name, words_patch(p, dp), words_patch(c, dc), None, 'admission-order'
    for offset in (2048, 8720, 0):
        cc = bytearray(c); cc[offset:offset + 192] = p
        yield f'readonly-overlap-{offset}', p, bytes(cc), offset, 'readonly-alias-contract'


def main():
    require(not (DEST / 'review.json').exists(), 'fresh review receipt')
    for rel, git in PINS.items():
        require(identity(read(WORK / rel))['git_blob'] == git, 'fixed Git blob: ' + rel)
    original = read(WORK / 'model-01/inputs/driver.py')
    revised = read(WORK / 'tools/check_disk_init_brk_data_admission_source.py')
    old_ast, new_ast = ast.parse(original), ast.parse(revised)
    old_fns = {n.name: ast.dump(n, include_attributes=False) for n in old_ast.body if isinstance(n, ast.FunctionDef)}
    new_fns = {n.name: ast.dump(n, include_attributes=False) for n in new_ast.body if isinstance(n, ast.FunctionDef)}
    unchanged = sorted(set(old_fns) - {'main'})
    require(len(unchanged) == 8 and all(old_fns[n] == new_fns[n] for n in unchanged), 'eight old helpers unchanged')
    require(set(new_fns) - set(old_fns) == {'write_verified_receipt'}, 'one new receipt helper only')
    require([ast.dump(n, include_attributes=False) for n in old_ast.body if not isinstance(n, ast.FunctionDef)] ==
            [ast.dump(n, include_attributes=False) for n in new_ast.body if not isinstance(n, ast.FunctionDef)], 'module constants/imports/entry unchanged')
    selected = ast.Module(body=[n for n in new_ast.body if isinstance(n, ast.FunctionDef)
                               and n.name in ('need', 'write_verified_receipt')], type_ignores=[])
    io_report = json.loads(read(WORK / 'receipt-io-01/report.json'))
    require(io_report['selected_AST_sha256'] == hashlib.sha256(ast.dump(selected, include_attributes=False).encode()).hexdigest(), 'selected IO-only AST')
    require(io_report['driver'] == identity(revised) and io_report['check_source'] == identity(read(WORK / 'tools/check_brk_admission_receipt_io.py')), 'IO receipt source identities')
    require(io_report['status'] == 'PASS' and io_report['case_count'] == 16, 'file-only controls PASS')
    for label in ('HIA_source_model_calls', 'driver_main_calls', 'core_imports', 'compiler_calls', 'linker_calls', 'subject_calls'):
        require(io_report[label] == 0, 'IO scope: ' + label)
    modes = ('success', 'open-before-create', 'write-partial', 'close', 'chmod', 'read', 'compare', 'existing')
    require([(r['receipt_status'], r['fault']) for r in io_report['cases']] == [(s, m) for s in ('PASS', 'FAILED') for m in modes], '16 exact file control cases')
    for row in io_report['cases']:
        fault, status = row['fault'], row['receipt_status']
        p = WORK / 'receipt-io-01' / (status.lower() + '-' + fault + '.json')
        require(row['expected_outcome_matched'] is True and p.exists() == row['exists_after'], 'IO control observed file state')
        if fault in ('success', 'existing'):
            raw = read(p)
            require(row['retained_identity'] == identity(raw) and row['unlink_calls'] == 0, 'retained verified/external file')
            if fault == 'success':
                require(json.loads(raw) == {'status': status, 'u64': MAX} and row['caught'] is None, 'verified file content')
            else:
                require(raw == b'owned-by-someone-else\n' and row['caught'] == 'FileExistsError', 'foreign file retained')
        else:
            require(row['retained_identity'] is None and row['unlink_calls'] == (0 if fault == 'open-before-create' else 1), 'unverified owned file removed')
            require(row['caught'] == ('ValueError' if fault == 'compare' else 'OSError'), 'recorded injected error')
    report_raw = read(WORK / 'model-01/report.json')
    report = json.loads(report_raw)
    require(report['status'] == 'PASS' and report['driver'] == identity(original), '739 results stay attributed to old driver')
    require(report['source_model_calls'] == report['completed_model_calls'] == 739, 'actual report count')
    for label in ('native_subject_entries', 'provider_entries', 'native_library_loads', 'compiler_calls', 'linker_calls', 'guest_executions', 'provider_doubles'):
        require(report[label] == 0, 'original reported zero: ' + label)
    require(report['VM_route_interpreted'] is False and report['runtime_activation'] is False and report['full_linux_acceptance'] == 'HOLD', 'inactive scope')
    output = WORK / 'model-01'
    files = {p.relative_to(output).as_posix() for p in output.rglob('*') if p.is_file()}
    require(files == set(report['artifacts']) | {'report.json'}, 'entire original output inventory')
    for rel, ident in report['artifacts'].items():
        require(identity(read(output / rel)) == ident, 'saved artifact: ' + rel)
    for name, row in report['fixed_inputs'].items():
        snap = read(output / 'inputs' / name)
        require(identity(snap) == row['identity'], 'saved exact fixed input: ' + name)
        if name != 'driver.py':
            require(read(row['path']) == snap, 'unchanged live source: ' + name)
    require(report['model'] == identity(read(output / 'inputs/source-model.py'))
            and report['source'] == identity(read(output / 'inputs/admission.hepta')), 'exact core and HIA identity')
    gz = read(output / 'cases.jsonl.gz')
    require(base64.b64decode(read(WORK / 'model-01-cases.jsonl.gz.base64').strip(), validate=True) == gz, 'lossless remote base64 transfer source')
    source = read(output / 'inputs/admission.hepta').decode()
    functions = set(re.findall(r'^fn ([A-Za-z0-9_]+)\(', source, re.M))
    require(len(functions) == 9 and 'native_disk_init_brk_syscall' not in functions, 'closed nine-function source')
    counts, cats, reasons, branches = Counter(), Counter(), Counter(), Counter()
    steps = max_steps = max_depth = root_bytes = guard_bytes = 0
    stream_hash, stream_bytes = hashlib.sha256(), 0
    expected = iter(expected_cases())
    names, alias_rows = [], []
    numeric_witnesses = dict(same_page_refusals=0, shrinking_refusals=0, high_bit_requests=0,
                             request_zero_refusals=0, wrapping_usage_cases=0)
    left, right = bytes(range(32)), bytes(range(255, 223, -1))
    with gzip.open(output / 'cases.jsonl.gz', 'rb') as stream:
        for index, raw in enumerate(stream):
            stream_hash.update(raw); stream_bytes += len(raw)
            row = json.loads(raw)
            name, policy, context, alias, category = next(expected)
            require((row['case'], row['category'], row['readonly_alias_offset']) == (name, category, alias), 'complete ordered declared case inventory')
            require(name not in names and row['ordinary_model_only'] is True, 'unique ordinary case')
            names.append(name)
            actual_allocs = {}
            for label, alloc in row['allocations'].items():
                data = bytes.fromhex(alloc['complete_before_hex'])
                require(identity(data) == alloc['before'] == alloc['after'] and alloc['complete_bytes_equal'] is True, 'complete saved allocation identity')
                require(data[:32] == left and data[-32:] == right, 'both actual saved guard bands')
                actual_allocs[label] = data
                root_bytes += len(data) - 64; guard_bytes += 64
            expected_allocs = ({'policy': left + policy + right, 'context': left + context + right}
                              if alias is None else {'shared': left + context + right})
            require(actual_allocs == expected_allocs, 'entire roots equal declared input case')
            descriptors = ([dict(label='policy', storage='policy', start=32, length=len(policy), mutable=False),
                            dict(label='context', storage='context', start=32, length=len(context), mutable=False)] if alias is None else
                           [dict(label='policy', storage='shared', start=32 + alias, length=192, mutable=False),
                            dict(label='context', storage='shared', start=32, length=40960, mutable=False)])
            require(row['views'] == descriptors, 'actual view offsets, lengths and shared storage')
            saved_policy, saved_context = [actual_allocs[v['storage']][v['start']:v['start'] + v['length']] for v in row['views']]
            require((saved_policy, saved_context) == (policy, context), 'view slices bind actual bytes')
            expected_status, reason = independent_decision(saved_policy, saved_context)
            require((row['expected_status'], row['actual_status'], row['oracle_reason']) == (expected_status, expected_status, reason), 'independent integer result from saved root bytes')
            r = row['receipt']
            require(r['buffer_byte_writes'] == {} and r['written_positions'] == {}
                    and r['operation_counts'].get('buffer.store', 0) == 0 and r['loans_created'] == r['loans_ended'] == 0, 'zero store and no borrow receipt')
            require(set(r['function_entries']) <= functions and r['function_entries']['native_disk_init_brk_data_admission'] == 1, 'exact closed export and private functions only')
            require(sum(r['function_entries'].values()) == r['operation_counts'].get('call', 0) + 1, 'call/entry count equation')
            require(r['steps'] == sum(r['function_entries'].values()) + 2 * sum(r['block_entries'].values()) + sum(r['operation_counts'].values()), 'original model tick count equation')
            require(sum(r['buffer_byte_reads'].values()) == r['operation_counts'].get('buffer.load', 0), 'byte-load accounting')
            require(r['step_limit'] == 120000 and r['call_depth_limit'] == 16
                    and 1 <= r['maximum_call_depth'] <= 16 and r['steps'] <= 120000, 'bounded trace counters')
            require(r['function_entries'].get('native_linux_brk_preflight', 0) == (1 if expected_status in (0, 1) else 0), 'raw scalar called only after structural gates')
            counts[str(expected_status)] += 1; cats[category] += 1; reasons[reason] += 1
            branches.update(r['branch_counts']); steps += r['steps']
            max_steps = max(max_steps, r['steps']); max_depth = max(max_depth, r['maximum_call_depth'])
            if alias is not None:
                alias_rows.append(dict(case=name, offset=alias, status=expected_status))
            if category == 'raw-numeric-boundary':
                request, current = u64(context, 400), u64(policy, 80)
                numeric_witnesses['high_bit_requests'] += bool(request >> 63)
                numeric_witnesses['request_zero_refusals'] += (request == 0 and expected_status == 1)
                numeric_witnesses['wrapping_usage_cases'] += (request - BASE + u64(policy, 24) - DATA < 0 or request - BASE + u64(policy, 24) - DATA > MAX)
                if reason == 'finite-data-bytes':
                    numeric_witnesses['same_page_refusals'] += (request // 4096 == current // 4096)
                    numeric_witnesses['shrinking_refusals'] += (request < current)
    require(next(expected, None) is None and len(names) == 739, 'exact finite inventory exhausted')
    for field, observed in [('status_counts', counts), ('category_counts', cats), ('oracle_reason_counts', reasons), ('branch_counts', branches)]:
        require(report[field] == dict(observed), 'independent aggregate: ' + field)
    for field, observed in [('steps_total', steps), ('maximum_case_steps', max_steps), ('maximum_call_depth', max_depth),
                            ('complete_root_bytes_compared', root_bytes), ('redzone_bytes_compared', guard_bytes)]:
        require(report[field] == observed, 'exact observed aggregate: ' + field)
    require(report['full_trace']['decoded_bytes'] == stream_bytes and report['full_trace']['decoded_sha256'] == stream_hash.hexdigest()
            and report['full_trace']['compressed'] == identity(gz) and report['full_trace']['cases'] == len(names), 'whole compressed/uncompressed trace binding')
    require(report['full_trace']['HIA_calls_during_readback'] == 0, 'original readback attribution')
    stdout = [json.loads(line) for line in read(WORK / 'model-01.stdout').splitlines()]
    require([x['progress_model_calls'] for x in stdout[:-1]] == list(range(64, 739, 64)), 'original progress ledger')
    require(stdout[-1]['report'] == identity(report_raw) and stdout[-1]['source_model_calls'] == 739 and read(WORK / 'model-01.stderr') == b'', 'raw final model stdout/report')
    io_stdout = json.loads(read(WORK / 'receipt-io-01.stdout'))
    require(io_stdout['report'] == identity(read(WORK / 'receipt-io-01/report.json')) and read(WORK / 'receipt-io-01.stderr') == b'', 'raw file-control streams')
    for path, ident in list(SEEN.items()):
        require(identity(Path(path).read_bytes()) == ident, 'final complete input readback: ' + path)
    result = dict(
        schema='heptakernel.brk-data-admission-model-independent-review.v1',
        status='STATIC_AND_SAVED_DATA_REVIEW_PASS',
        reviewed_original_driver=identity(original), reviewed_io_revision=identity(revised),
        original_model_report=identity(report_raw), source_review_git_blob='be01d90d168e8b6746d52c5460ac8461fb1e90de',
        trace=dict(compressed=identity(gz), decoded_bytes=stream_bytes, decoded_sha256=stream_hash.hexdigest(), cases=len(names)),
        independent_recomputed=dict(status_counts=dict(sorted(counts.items())), category_counts=dict(sorted(cats.items())),
            oracle_reason_counts=dict(sorted(reasons.items())), complete_root_bytes=root_bytes, guard_bytes=guard_bytes,
            steps_total=steps, maximum_case_steps=max_steps, maximum_call_depth=max_depth, numeric_witnesses=numeric_witnesses,
            readonly_aliases=alias_rows, complete_ordered_case_roots_and_guards_matched=True,
            independent_integer_oracle_evaluated_from_all_saved_roots=True, no_HIA_or_candidate_code_used_for_recomputation=True,
            original_function_entry_and_step_equations_checked=True, all_original_report_aggregates_equal=True),
        closed_finding=dict(original_driver='0806789525a18f522a9d1ee62b5c33a820eb420c',
            description='Final PASS write/chmod/readback outside try could retain unverified PASS after I/O exception.',
            fix_driver='57e2d711bb81b7c7747cf8945f37c9fe4926c58b',
            status='CLOSED_BY_STATIC_DELTA_AND_RECORDED_FILE_ONLY_CONTROLS',
            unchanged_helper_AST=unchanged, only_existing_function_changed='main', new_helper='write_verified_receipt',
            file_control_report=identity(read(WORK / 'receipt-io-01/report.json')), controls=16,
            original_739_model_results_not_rerun_or_reattributed=True),
        input_inventory=SEEN, complete_final_readback=True,
        scope=dict(reviewer_HIA_calls=0, reviewer_driver_imports_or_calls=0, reviewer_core_imports_or_calls=0,
                   reviewer_author_calls=0, reviewer_compiler_calls=0, reviewer_linker_calls=0,
                   reviewer_native_calls=0, reviewer_library_loads=0, reviewer_guest_calls=0,
                   reviewer_provider_calls=0, refs_changed=False),
        limitations=[
            'Raw full before-allocation bytes are saved; the actual after allocation is bound by equal full-byte identity and the frozen driver direct comparison. A second distinct after-hex field is not stored.',
            'This review does not reinterpret HIA or replay the access-event stream; per-case event digests remain reports from the frozen model.',
            'The 739 source-model results belong only to original driver 08067895; revision 57e2d711 has file-I/O controls, not a second HIA campaign.',
            'The file cleanup contract assumes unlink remains available; arbitrary filesystem failure that prevents deletion cannot be cured by software.',
            'Fixture metadata is not proof of a live MM, kernel authority, physical PMM ownership, authentic limits, or locking.',
            'The composed VM and every provider were not interpreted or replaced. Old active routes still bypass this inactive admission prefix.',
            'No compiled code, native stack, VMA, physical effects, real syscall, runtime activation, or full Linux completion follows.'])
    raw = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    with (DEST / 'review.json').open('xb') as f:
        f.write(raw)
    require((DEST / 'review.json').read_bytes() == raw, 'review full self-read')
    print(json.dumps(dict(status=result['status'], report=identity(raw), cases=739, reviewer_HIA_calls=0,
                         source_native_calls=0, file_controls_read=16), sort_keys=True))


if __name__ == '__main__':
    main()
