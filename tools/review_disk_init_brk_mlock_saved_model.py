#!/usr/bin/env python3
"""Independent arithmetic/fixture/static-CFG audit of one saved transcript.

No project Python is imported or evaluated. No HIA program is interpreted.
This streams existing gzip JSON rows, reconstructs declared fixture bytes,
checks a separately written integer predicate, and checks saved receipt
counts by static block/call/edge conservation. It never invokes a process.
"""
from pathlib import Path
from collections import Counter
import argparse
import ast
import gzip
import hashlib
import json
import re
import struct

BASE = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
RECORDED_WORK = BASE / 'brk-mlock-admission-source-work'
WORK = RECORDED_WORK
MODEL = WORK / 'model-01'
OUT = BASE / 'brk-mlock-model-independent-review'
MAX = (1 << 64) - 1
LOW, HIGH, DATA = 0x40008000, 0x40048000, 0x40004000
ENTRY = 'native_disk_init_brk_mlock_admission'
PREFIX = 'native_disk_init_brk_data_admission'
SCALAR = 'native_linux_mlock_future_ok'
CONFIG = {0: 3616443566396951368, 8: 2, 184: 752, 192: 8736,
          200: 16928, 208: 2048, 216: 24576, 224: LOW, 232: HIGH,
          240: 5184, 248: 0, 256: 3616443630821460808, 264: 2, 376: 0}
PINS = {
    'report.json': '14159d9a481ea2159941e28c411a50c05fd4384b',
    'cases.jsonl.gz': '42d3d77be5c426b19517895f32085a7e979b464d',
    'inputs/admission.hepta': '9d3349e18edee9ef43a46003c986a101791727c8',
    'inputs/driver.py': '99dbf5f80af3ded5a190b9e676099afd5e35b574',
    'inputs/source-model.py': '17640f77dd5ccaeb1a67042ca2006145cf1b286d',
    'inputs/prefix-oracle-original-driver.py': '0806789525a18f522a9d1ee62b5c33a820eb420c',
    'inputs/abi.json': 'a58ee2ccc9232aa6cb6e69305cc8b8bb5e5710a5',
    'inputs/proof.json': '0cd419f67da71a5ea0f65ad267996221bdf146c0',
}


def need(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def compact(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def u64(raw, at):
    return int.from_bytes(raw[at:at + 8], 'little')


def change(raw, at, value):
    raw[at:at + 8] = (value & MAX).to_bytes(8, 'little')


def original_fixture(current=LOW + 23, end_data=DATA + 0x123, soft=MAX,
                     requested=None, anonymous=5, heap=None, byte_epoch=None,
                     default_locked=0):
    """Independent construction from the recorded fixed ABI layout."""
    h = (1 if current == LOW else 2) if heap is None else heap
    e = max(3, h) if byte_epoch is None else byte_epoch
    global_epoch, parity = (anonymous + h - 1) & MAX, (anonymous - 1) & 1
    words = (3549752701481208136, 1, DATA, end_data, LOW, LOW,
             3544415723411556680, 1, e, LOW, current, HIGH, LOW, HIGH,
             soft, MAX, MAX, MAX, global_epoch, anonymous, h, parity, 0, default_locked)
    p = b''.join((x & MAX).to_bytes(8, 'little') for x in words)
    c = bytearray(40960)
    for at, val in CONFIG.items():
        change(c, at, val)
    c[752:816] = p[48:112]
    for at, val in ((272, anonymous), (280, parity), (360, global_epoch),
                    (368, (current - LOW + 4095) // 4096), (384, 0), (392, 12),
                    (400, current + 1 if requested is None else requested),
                    (8192, int.from_bytes(b'HKVM0001', 'little')), (8200, 1), (8208, anonymous), (8216, 64),
                    (8736, int.from_bytes(b'HKVM0001', 'little')), (8744, 1), (8752, h), (8760, 64)):
        change(c, at, val)
    return p, bytes(c)


def prefix_relation(p, c):
    if (len(p), len(c)) != (192, 40960):
        return 128, 'root-shape'
    w = [u64(p, n * 8) for n in range(24)]
    if w[:3] != [3549752701481208136, 1, DATA] or not DATA <= w[3] <= LOW or w[4:6] != [LOW, LOW]:
        return 133, 'ELF-accounting-format'
    magic, version, epoch, minimum, current, ceiling, first, last = w[6:14]
    geometry = (first % 4096 == last % 4096 == 0 and 4096 <= first < last
                and last <= (1 << 47) - 4096 and last - first <= 262144
                and first <= minimum <= current <= ceiling <= last)
    if (magic, version) != (3544415723411556680, 1) or epoch == 0 or not geometry or (minimum, first, last) != (LOW, LOW, HIGH):
        return 129, 'brk-state-format'
    if w[14] > w[15] or w[16] > w[17]:
        return 130, 'limit-pair-format'
    glob, anon, heap, active = w[18:22]
    mapping = (anon >= 1 and heap >= 1 and anon + heap - 1 <= MAX
               and glob == anon + heap - 1 and active == ((anon - 1) & 1)
               and heap <= epoch and (heap != 1 or current == LOW))
    if not mapping:
        return 131, 'mapping-epoch-format'
    if w[23] > 1:
        return 132, 'locking-format-only'
    if any(u64(c, at) != val for at, val in CONFIG.items()):
        return 135, 'v2-context-projection'
    if u64(c, 384) != 0:
        return 136, 'normalized-phase'
    if u64(c, 392) != 12:
        return 137, 'normalized-number'
    if p[48:112] != c[752:816]:
        return 134, 'complete-brk-state-binding'
    live = ((glob, anon, anon, heap, active, (current - LOW + 4095) // 4096)
            == tuple(u64(c, at) for at in (360, 272, 8208, 8752, 280, 368)))
    if not live:
        return 134, 'current-mapping-projection-binding'
    request = u64(c, 400)
    if request < minimum:
        return 1, 'raw-minimum'
    # Both unsigned differences and their sum are modulo 2^64.
    total_bytes = (request + w[3] - LOW - DATA) % (1 << 64)
    if w[14] < MAX and total_bytes > w[14]:
        return 1, 'finite-data-bytes'
    return 0, 'raw-preflight-admitted'


def plan_relation(c):
    state = [u64(c, 752 + n * 8) for n in range(8)]
    epoch, minimum, current, ceiling, first, last = state[2:]
    request = u64(c, 400)
    up = lambda x: ((x + 4095) % (1 << 64)) // 4096 * 4096
    old, proposed = up(current), up(request)
    if request == 0:
        decision = 0
    elif not minimum <= request <= ceiling or (request != current and epoch == MAX):
        decision = 4
    else:
        decision = 1 if old == proposed else (2 if proposed > old else 3)
    target = request if decision in (1, 2, 3) else current
    new = up(target)
    width = abs(new - old) % (1 << 64)
    start = min(old, new) if width else 0
    return [3544421220969695560, 1, request, decision, target, old, new,
            start, width, width // 4096, epoch, minimum, current, ceiling, first, last]


def with_plan(c):
    result = bytearray(c)
    if len(c) >= 944:
        result[816:944] = b''.join(x.to_bytes(8, 'little') for x in plan_relation(c))
    return bytes(result)


def expectation(p, c, cap):
    first, reason = prefix_relation(p, c)
    detail = {'prefix_status': first, 'prefix_reason': reason,
              'expected_plan_match_calls': 0, 'expected_mlock_scalar_calls': 0,
              'expected_mlock_budget_blocks': 0}
    if first:
        detail['reason'] = 'prefix:' + reason
        return first, detail
    wanted = plan_relation(c)
    actual = [u64(c, 816 + n * 8) for n in range(16)]
    detail.update(expected_plan_words=wanted, actual_plan_words=actual,
                  expected_plan_match_calls=1, plan_decision=wanted[3])
    wrong = [n for n in range(16) if actual[n] != wanted[n]]
    if wrong:
        detail.update(reason='complete-sixteen-word-plan-binding', first_mismatched_word=wrong[0])
        return 138, detail
    if wanted[3] != 2:
        detail['reason'] = 'no-additional-mlock-check-for-non-growth'
        return 0, detail
    locked, owned, soft = u64(p, 184), u64(p, 176), u64(p, 128)
    pages = wanted[8] // 4096
    detail.update(expected_mlock_scalar_calls=1, def_locked=locked, cap_ipc_lock=cap,
                  admitted_span_bytes=wanted[8], admitted_span_pages=pages,
                  locked_vm_pages=owned, memlock_soft_bytes=soft)
    if locked > 1 or cap > 1:
        detail['reason'] = 'growth-Boolean-encoding-refusal'
        return 2, detail
    if not locked:
        detail['reason'] = 'growth-unlocked'
        return 0, detail
    if cap:
        detail['reason'] = 'growth-authenticated-capability-Boolean'
        return 0, detail
    sum_pages = (owned + pages) % (1 << 64)
    limit = soft // 4096
    detail.update(expected_mlock_budget_blocks=1, wrapped_total_locked_pages=sum_pages,
                  memlock_limit_pages=limit, page_addition_wrapped=(owned + pages > MAX))
    fits = sum_pages <= limit
    detail['reason'] = 'growth-page-budget-allowed' if fits else 'growth-page-budget-denied'
    return (0 if fits else 2), detail


def prefix_fixtures():
    serial = 0
    for delta in (0, 23, 4096):
        current = LOW + delta
        for data_size in (0, 0x123, 0x4000):
            requests = {0, LOW - 1, LOW, LOW + 1, max(0, current - 1), current,
                        current + 1, LOW + 4096, HIGH, HIGH + 1, 1 << 63, MAX}
            for request in sorted(requests):
                used = (request - LOW + data_size) & MAX
                limits = {0, max(0, used - 1), used, min(MAX, used + 1), MAX - 1, MAX}
                for limit in sorted(limits):
                    p, c = original_fixture(current=current, end_data=DATA + data_size,
                                            soft=limit, requested=request)
                    yield f'numeric-{serial:04d}', p, c, None, 'raw-numeric-boundary'
                    serial += 1
    p, c = original_fixture()
    for field in range(24):
        for bit in (0, 63):
            changed = bytearray(p)
            change(changed, field * 8, u64(changed, field * 8) ^ (1 << bit))
            yield f'payload-word-{field:02d}-bit-{bit}', bytes(changed), c, None, 'every-payload-field'
    for byte in range(64):
        changed = bytearray(c)
        changed[752 + byte] ^= 1
        yield f'brk-byte-stale-{byte:02d}', p, bytes(changed), None, 'every-brk-state-byte'
    for at in (360, 272, 8208, 8752, 280, 368):
        for bit in (0, 63):
            changed = bytearray(c)
            change(changed, at, u64(changed, at) ^ (1 << bit))
            yield f'projection-{at}-bit-{bit}', p, bytes(changed), None, 'mapping-projection'
    for at in CONFIG:
        changed = bytearray(c)
        change(changed, at, u64(changed, at) ^ 1)
        yield f'context-profile-{at}', p, bytes(changed), None, 'every-context-marker'
    for at in (384, 392):
        for value in (1, 2, 1 << 32, MAX):
            changed = bytearray(c)
            change(changed, at, value)
            yield f'request-{at}-{value}', p, bytes(changed), None, 'full-u64-request-fields'
    changed = bytearray(c)
    change(changed, 392, (1 << 32) | 12)
    yield 'number-high-bits-not-masked', p, bytes(changed), None, 'full-u64-request-fields'
    for at in range(408, 448, 8):
        changed = bytearray(c)
        change(changed, at, MAX)
        yield f'unused-argument-{at}', p, bytes(changed), None, 'unused-brk-arguments'
    for length in (0, 1, 191, 193):
        yield f'payload-size-{length}', (p + b'\xa5' * 193)[:length], c, None, 'exact-root-shape'
    for length in (0, 1, 40959, 40961):
        yield f'context-size-{length}', p, (c + b'\xa5')[:length], None, 'exact-root-shape'
    boundaries = (
        ('max-anonymous-empty-heap', MAX, 1, MAX, LOW),
        ('max-heap', 1, MAX, MAX, LOW + 23),
        ('mapping-addition-overflow', 2, MAX, MAX, LOW + 23),
        ('heap-generation-zero', 5, 0, 3, LOW + 23),
        ('anonymous-generation-zero', 0, 2, 3, LOW + 23),
        ('heap-ahead-of-byte-epoch', 5, 4, 3, LOW + 23),
        ('initial-heap-nonempty', 5, 1, 3, LOW + 23))
    for name, anon, heap, epoch, current in boundaries:
        pp, cc = original_fixture(current=current, anonymous=anon, heap=heap, byte_epoch=epoch)
        yield name, pp, cc, None, 'epoch-boundary'
    for locked in (0, 1):
        pp, cc = original_fixture(default_locked=locked)
        changed = bytearray(pp)
        change(changed, 176, MAX)
        yield f'locking-facts-do-not-add-mlock-check-{locked}', bytes(changed), cc, None, 'scope-boundary'
    order = (
        ('ELF-before-brk', ((0, 0), (48, 0)), ()),
        ('brk-before-limits', ((48, 0), (112, 1), (120, 0)), ()),
        ('limits-before-epoch', ((112, 1), (120, 0), (160, 0)), ()),
        ('epoch-before-locking', ((160, 0), (184, 2)), ()),
        ('format-before-context', ((184, 2),), ((0, 0),)),
        ('context-before-phase', (), ((0, 0), (384, 1))),
        ('phase-before-number', (), ((384, 1), (392, 0))),
        ('number-before-stale', (), ((392, 0), (784, LOW))),
        ('stale-before-numeric', ((112, 0),), ((784, LOW), (400, MAX))))
    for name, pp_changes, cc_changes in order:
        pp, cc = bytearray(p), bytearray(c)
        for at, value in pp_changes:
            change(pp, at, value)
        for at, value in cc_changes:
            change(cc, at, value)
        yield name, bytes(pp), bytes(cc), None, 'admission-order'
    for alias in (2048, 8720, 0):
        cc = bytearray(c)
        cc[alias:alias + len(p)] = p
        yield f'readonly-overlap-{alias}', p, bytes(cc), alias, 'readonly-alias-contract'


def growth_fixture(current=LOW, requested=LOW + 1, locked=1, locked_pages=0,
                   memlock_soft=0, data_soft=MAX, byte_epoch=None):
    p, c = original_fixture(current=current, requested=requested, soft=data_soft,
                            byte_epoch=byte_epoch, default_locked=locked)
    pp = bytearray(p)
    change(pp, 128, memlock_soft)
    change(pp, 176, locked_pages)
    return bytes(pp), with_plan(c)


def fixtures():
    for name, p, c, alias, category in prefix_fixtures():
        yield 'prefix-' + name, p, with_plan(c), 0, alias, 'retained-prefix:' + category, {'retained_prefix_case': name}
    p, c = growth_fixture()
    for field in range(16):
        for bit in range(64):
            cc = bytearray(c)
            at = 816 + field * 8
            change(cc, at, u64(cc, at) ^ (1 << bit))
            yield (f'plan-word-{field:02d}-bit-{bit:02d}', p, bytes(cc), 0, None,
                   'every-plan-word-every-bit', {'plan_mutation_word': field, 'plan_mutation_bit': bit})
    for pages in range(1, 65):
        for delta in (-1, 0, 1):
            p, c = growth_fixture(requested=LOW + (pages - 1) * 4096 + 1,
                                   locked_pages=13, memlock_soft=(pages + 13) * 4096 + delta)
            yield (f'page-budget-pages-{pages:02d}-byte-delta-{delta}', p, c, 0, None,
                   'all-growth-spans-and-byte-rounding', {'growth_pages': pages, 'soft_byte_delta': delta})
    for pages in (1, 2, 63, 64):
        for owned in (0, MAX, MAX - 1, MAX - 63, MAX - 64, MAX >> 12, 1 << 63):
            for soft in (0, 4095, 4096, MAX, MAX - 1, 1 << 63):
                p, c = growth_fixture(requested=LOW + (pages - 1) * 4096 + 1,
                                       locked_pages=owned, memlock_soft=soft)
                yield f'wrap-{pages}-{owned}-{soft}', p, c, 0, None, 'u64-page-addition-and-high-limits', {'growth_pages': pages}
    caps = (0, 1, 2, 255, 1 << 32, 1 << 63, MAX)
    for cap in caps:
        for locked in (0, 1):
            for pages in (1, 64):
                for owned in (0, MAX):
                    for soft in (0, MAX):
                        p, c = growth_fixture(requested=LOW + (pages - 1) * 4096 + 1,
                                               locked=locked, locked_pages=owned, memlock_soft=soft)
                        yield (f'cap-{cap}-locked-{locked}-pages-{pages}-owned-{owned}-soft-{soft}', p, c,
                               cap, None, 'Boolean-capability-matrix', {'growth_pages': pages})
    nongrowth = (
        ('same-page', LOW + 23, LOW + 24, None),
        ('same-value', LOW + 23, LOW + 23, None),
        ('shrink', LOW + 8193, LOW + 4097, None),
        ('shrink-to-minimum', LOW + 8193, LOW, None),
        ('absolute-ceiling-refusal', LOW + 23, HIGH + 1, None),
        ('epoch-exhaustion-same-page', LOW + 23, LOW + 24, MAX),
        ('epoch-exhaustion-growth', LOW, LOW + 1, MAX),
        ('raw-query-minimum-first', LOW + 23, 0, None))
    for name, current, requested, epoch in nongrowth:
        for cap in caps:
            for owned in (0, MAX):
                for soft in (0, MAX):
                    p, c = growth_fixture(current=current, requested=requested, byte_epoch=epoch,
                                           locked_pages=owned, memlock_soft=soft)
                    yield (f'{name}-cap-{cap}-pages-{owned}-soft-{soft}', p, c, cap, None,
                           'non-growth-and-query-do-not-call-mlock', {'non_growth_kind': name})
    for current, request, name in ((LOW + 4096, LOW + 4097, 'raw-delta-one-vs-page'),
                                   (LOW + 23, LOW + 4097, 'raw-delta4074-vs-page')):
        for soft in (0, 4095, 4096):
            p, c = growth_fixture(current=current, requested=request, memlock_soft=soft)
            yield name + '-soft-' + str(soft), p, c, 0, None, 'span-bytes-not-raw-delta-or-page-count', {}
    for name, data, cap in (('data-before-plan-before-cap', 0, MAX),
                             ('plan-before-invalid-cap', MAX, MAX),
                             ('plan-before-budget-denied', MAX, 0)):
        p, c = growth_fixture(data_soft=data)
        cc = bytearray(c)
        change(cc, 936, u64(cc, 936) ^ (1 << 63))
        yield name, p, bytes(cc), cap, None, 'new-admission-order-witnesses', {}
    for name, current, request in (('finite-data-same-page-before-mlock', LOW + 23, LOW + 24),
                                   ('finite-data-shrink-before-mlock', LOW + 8193, LOW + 4097)):
        p, c = growth_fixture(current=current, requested=request, data_soft=0, memlock_soft=MAX)
        yield name, p, c, 1, None, 'raw-data-check-before-nongrowth-shortcut', {}
    for alias in (2048, 32768):
        for soft in (0, 4096):
            p, c = growth_fixture(memlock_soft=soft)
            cc = bytearray(c)
            cc[alias:alias + len(p)] = p
            yield f'growth-readonly-alias-{alias}-soft-{soft}', p, bytes(cc), 0, alias, 'growth-readonly-alias-contract', {}


def static_inventory(raw):
    """Extract syntax/counts/edges only; there is no SSA value evaluator."""
    functions, blocks = {}, {}
    fn = block = None
    for line in raw.decode().splitlines():
        if line.startswith('hia-asm.') or line.startswith('exports('):
            continue
        if m := re.fullmatch(r'fn (\w+)\((.*?)\) -> \((\w+)\) effects\((.*?)\) entry\((\w+)\)', line):
            fn, params, result, effects, entry = m.groups()
            need(fn not in functions, 'unique function')
            functions[fn] = {'entry': fn + '.' + entry, 'result': result,
                             'params': [x.split(':')[1] for x in params.split(',') if x],
                             'effects': effects.split(',') if effects else [], 'blocks': []}
        elif m := re.fullmatch(r'block (\w+)\(.*\)', line):
            block = fn + '.' + m[1]
            need(block not in blocks, 'unique block')
            blocks[block] = {'function': fn, 'ops': Counter(), 'calls': Counter(), 'term': None}
            functions[fn]['blocks'].append(block)
        elif m := re.fullmatch(r'  (?:\w+:\w+|_) = ([\w.]+)\([^)]*\)(?: (.*))?', line):
            op, attr = m.groups()
            blocks[block]['ops'][op] += 1
            if op == 'call':
                blocks[block]['calls'][json.loads(attr)['function']] += 1
        elif m := re.fullmatch(r'  branch \w+ (\w+)\([^)]*\) (\w+)\([^)]*\)', line):
            blocks[block]['term'] = ('branch', fn + '.' + m[1], fn + '.' + m[2])
        elif m := re.fullmatch(r'  jump (\w+)\([^)]*\)', line):
            blocks[block]['term'] = ('jump', fn + '.' + m[1])
        elif re.fullmatch(r'  ret\(\w+\)', line):
            blocks[block]['term'] = ('ret',)
        elif line == 'end':
            fn = block = None
        else:
            raise ValueError('unexpected fixed source syntax: ' + line)
    need(len(functions) == 19 and len(blocks) == 112, 'fixed source function/block counts')
    operations = Counter()
    call_sites = 0
    for name, b in blocks.items():
        need(b['term'] is not None, 'all blocks terminate')
        need(all(t in blocks for t in b['term'][1:]), 'closed CFG targets')
        need(all(t in functions for t in b['calls']), 'closed local calls')
        operations.update(b['ops'])
        call_sites += sum(b['calls'].values())
    need(call_sites == 105 and sum(operations.values()) == 504, 'source counts, excluding 112 terminators')
    need(not any(op == 'buffer.store' or op.startswith('borrow.') or op == 'loan.end' for op in operations), 'read-only no-loan source')
    need(functions[ENTRY]['params'] == ['readbuf', 'readbuf', 'u64']
         and functions[ENTRY]['result'] == 'u32' and functions[ENTRY]['effects'] == ['read', 'trap'], 'five-word entry signature')
    return functions, blocks, {'functions': 19, 'blocks': 112, 'value_statements': 504,
                              'terminators': 112, 'total_statement_lines': 616,
                              'local_call_sites': 105, 'imports': 0, 'stores': 0, 'loans': 0,
                              'operation_counts': dict(sorted(operations.items()))}


def project(d, fn):
    prefix = fn + '.'
    return {k[len(prefix):]: v for k, v in d.items() if k.startswith(prefix)}


def path_counter(block_names, decisions):
    return dict(Counter(block_names)), {k + (':true' if v else ':false'): 1 for k, v in decisions}


def check_paths(receipt, p, c, cap, status, info):
    blocks, branches, calls = receipt['block_entries'], receipt['branch_counts'], receipt['function_entries']
    def exact(fn, names, decisions=()):
        want_blocks, want_branches = path_counter(names, decisions)
        need(project(blocks, fn) == want_blocks and project(branches, fn) == want_branches,
             'independent path partition: ' + fn)
    path, choices = ['start'], [('start', info['prefix_status'] == 0)]
    if info['prefix_status']:
        path.append('preserve')
    else:
        path.append('plan')
        exact_plan = 'first_mismatched_word' not in info
        choices.append(('plan', exact_plan))
        if not exact_plan:
            path.append('stale_plan')
        else:
            path.append('decision')
            growth = info['plan_decision'] == 2
            choices.append(('decision', growth))
            if growth:
                path.append('locking')
                choices.append(('locking', status == 0))
            path.append('permitted' if status == 0 else 'denied')
    exact(ENTRY, path, choices)
    need(calls.get(PREFIX, 0) == calls.get(ENTRY, 0) == 1, 'one original prefix per entry')
    need(calls.get('mlock_brk_match_plan', 0) == info['expected_plan_match_calls']
         and calls.get(SCALAR, 0) == info['expected_mlock_scalar_calls']
         and blocks.get(SCALAR + '.budget', 0) == info['expected_mlock_budget_blocks'], 'mathematical admission ordering')
    path, choices = [], []
    if info['expected_mlock_scalar_calls']:
        path = ['begin']
        valid = info['def_locked'] in (0, 1) and cap in (0, 1)
        choices.append(('begin', valid))
        if valid:
            path.append('locked_state')
            unlocked = info['def_locked'] == 0
            choices.append(('locked_state', unlocked))
            if not unlocked:
                path.append('capability')
                choices.append(('capability', cap == 1))
                if cap == 0:
                    path.append('budget')
                    choices.append(('budget', status == 0))
        path.append('allowed' if status == 0 else 'denied')
    exact(SCALAR, path, choices)
    matched = info['expected_plan_match_calls']
    comparisons = 0 if not matched else info.get('first_mismatched_word', 15) + 1
    if matched:
        fail = 'first_mismatched_word' in info
        wanted = {'start': 1, 'loop': comparisons + int(not fail), 'word': comparisons,
                  ('refuse' if fail else 'accept'): 1}
        decision_counts = {'loop:true': comparisons}
        if not fail:
            decision_counts['loop:false'] = 1
        if comparisons - int(fail):
            decision_counts['word:true'] = comparisons - int(fail)
        if fail:
            decision_counts['word:false'] = 1
    else:
        wanted, decision_counts = {}, {}
    need(project(blocks, 'mlock_brk_match_plan') == wanted
         and project(branches, 'mlock_brk_match_plan') == decision_counts, 'first-mismatch stop and all sixteen reads')
    pb, br = Counter(), Counter()
    for index in range(comparisons):
        pb['start'] += 1
        br['start:' + ('true' if index == 0 else 'false')] += 1
        if index == 0:
            pb['word_0'] += 1
            continue
        for n in range(1, min(index, 7) + 1):
            pb['check_' + str(n)] += 1
            condition = (index == n) if n < 7 else (index >= 10)
            br['check_' + str(n) + (':true' if condition else ':false')] += 1
        pb['word_' + str(index) if index <= 6 else ('state_word' if index >= 10 else 'span_word')] += 1
    need(project(blocks, 'mlock_brk_plan_word') == dict(pb)
         and project(branches, 'mlock_brk_plan_word') == dict(br), 'each plan index reaches its exact field projection')
    read_calls = calls.get('brk_read_word', 0)
    need(project(blocks, 'brk_read_word') == ({'start': read_calls, 'loop': 9 * read_calls,
                                              'byte': 8 * read_calls, 'done': read_calls} if read_calls else {}),
         'every observed u64 reader uses eight bounded bytes')
    need(receipt['operation_counts'].get('buffer.load', 0) == read_calls * 8, 'all source loads belong to word reader')


def check_receipt(receipt, functions, blocks):
    required = {'steps', 'step_limit', 'maximum_call_depth', 'call_depth_limit', 'function_entries',
                'block_entries', 'operation_counts', 'branch_counts', 'buffer_byte_reads',
                'buffer_byte_writes', 'written_positions', 'loans_created', 'loans_ended', 'access_event_sha256'}
    need(set(receipt) == required, 'complete original receipt shape')
    observed_blocks = receipt['block_entries']
    actual_branches = receipt['branch_counts']
    for counters in ('function_entries', 'block_entries', 'operation_counts', 'branch_counts', 'buffer_byte_reads'):
        need(all(type(x) is int and x > 0 for x in receipt[counters].values()), 'positive typed receipt counters')
    need(set(observed_blocks) <= set(blocks) and set(receipt['function_entries']) <= set(functions), 'only closed functions/blocks recorded')
    incoming, function_calls, ops, returned, graph = Counter(), Counter({ENTRY: 1}), Counter(), Counter(), {}
    permitted_branch_keys = set()
    for name, times in observed_blocks.items():
        b = blocks[name]
        for op, n in b['ops'].items():
            ops[op] += times * n
        for callee, n in b['calls'].items():
            function_calls[callee] += times * n
            graph.setdefault(b['function'], set()).add(callee)
        term = b['term']
        if term[0] == 'branch':
            pair = [actual_branches.get(name + suffix, 0) for suffix in (':true', ':false')]
            need(sum(pair) == times, 'both branch outcomes exhaust saved visits: ' + name)
            for suffix, target, n in zip((':true', ':false'), term[1:], pair):
                permitted_branch_keys.add(name + suffix)
                incoming[target] += n
        elif term[0] == 'jump':
            incoming[term[1]] += times
        else:
            returned[b['function']] += times
    need(set(actual_branches) <= permitted_branch_keys, 'no extra branch receipts')
    need(dict(ops) == receipt['operation_counts'], 'all operation multiplicities rederived from fixed source blocks')
    need(dict(function_calls) == receipt['function_entries'] == dict(returned), 'local call/entry/return conservation')
    for fn, times in function_calls.items():
        incoming[functions[fn]['entry']] += times
    need(+incoming == Counter(observed_blocks), 'each saved block visit has an entry or predecessor edge')
    count = sum(function_calls.values()) + 2 * sum(observed_blocks.values()) + sum(ops.values())
    need(receipt['steps'] == count and receipt['step_limit'] == 120000 and count <= 120000, 'source receipt tick accounting and original limit')
    def depth(fn, ancestors):
        need(fn not in ancestors, 'no source recursion')
        return 1 + max((depth(c, ancestors | {fn}) for c in graph.get(fn, ())), default=0)
    structural_depth = depth(ENTRY, set())
    need(receipt['call_depth_limit'] == 16 and 1 <= receipt['maximum_call_depth'] <= structural_depth <= 16, 'saved depth within active static call graph')
    need(receipt['buffer_byte_writes'] == receipt['written_positions'] == {}
         and receipt['loans_created'] == receipt['loans_ended'] == 0, 'zero writes/loans')
    need(set(receipt['buffer_byte_reads']) <= {'policy', 'context'}
         and sum(receipt['buffer_byte_reads'].values()) == ops.get('buffer.load', 0), 'byte load census')
    need(re.fullmatch('[0-9a-f]{64}', receipt['access_event_sha256']) is not None, 'preserved original read-journal digest shape')
    return structural_depth



def function_bytes(raw, name):
    at = raw.index(b'fn ' + name.encode() + b'(')
    end = raw.index(b'\nend\n', at) + 5
    return raw[at:end]


def source_binding(read, source, abi, proof, driver, prefix_driver):
    deps = {}
    for name, wanted in abi['source_inputs'].items():
        raw = read(WORK / 'inputs' / name)
        need(identity(raw) == wanted, 'all original source/ABI/lock pins: ' + name)
        deps[name] = raw
    need(abi['source_sha256'] == identity(source)['sha256']
         and proof['source'] == identity(source), 'ABI/proof exact source')
    need(abi['exports'] == [ENTRY] and abi['imports'] == [] and abi['machine_argument_words'] == 5
         and abi['effects'] == ['read', 'trap'] and abi['result'] == 'u32'
         and abi['read_only_roots_may_alias'] is True, 'closed mixed signature and read-only alias contract')
    need(abi['metadata'] == {'arity': 3, 'bytes': 352, 'call_sites': 0, 'contract_word': 1,
         'effects': 10, 'kind': 2, 'magic': 'HIALVW01', 'parameter_types': [6, 6, 1],
         'records': 1, 'result_type': 3, 'stride': 320, 'version': 1}, 'source metadata declaration only')
    need(abi['plan_word_meanings'] == ['magic', 'version', 'requested', 'decision', 'target',
         'old_page_end', 'new_page_end', 'span_start', 'span_bytes', 'span_pages', 'state_epoch',
         'minimum', 'current', 'absolute_ceiling', 'arena_start', 'arena_end'], 'all sixteen field meanings')
    old_prefix = deps['src/disk_init_brk_data_admission.hepta']
    old_plan = deps['src/disk_init_brk_plan.hepta']
    for fn in proof['prefix_functions_unchanged']:
        need(function_bytes(source, fn) == function_bytes(old_prefix, fn), 'original prefix body: ' + fn)
    need(len(proof['prefix_functions_unchanged']) == 9, 'nine retained prefix functions')
    need(function_bytes(source, SCALAR) == function_bytes(deps['src/linux_mlock_future.hepta'], SCALAR), 'original mlock scalar body retained')
    adaptation = abi['plan_readonly_symbol_adaptation']
    need(len(adaptation) == 6 and adaptation == proof['plan_adaptations'], 'six exact plan adaptations')
    for old_name, row in adaptation.items():
        original = function_bytes(old_plan, old_name)
        adapted = function_bytes(source, row['new_name'])
        need(identity(original) == row['original'] and identity(adapted) == row['adapted'], 'plan body identities')
        inverse = adapted
        for from_name, old_row in adaptation.items():
            inverse = inverse.replace(old_row['new_name'].encode(), from_name.encode())
        inverse = inverse.replace(b'mlock_state_word', b'brk_read_word').replace(b'mlock_plan_word_read', b'brk_read_word')
        need(inverse == original, 'exact plan read-bias inverse: ' + old_name)
    scalar = function_bytes(source, SCALAR)
    need(b'int.add.wrap(requested_pages,budget_locked_pages)' in scalar
         and scalar.count(b'int.shr.checked(') == 2
         and b'page_shift:u64 = const() {"value":12}' in scalar
         and b'compare.le(total_locked_pages,limit_pages)' in scalar, 'original shift/add/unsigned relation')
    # Parse only. No selected AST or project module is compiled or executed here.
    tree = ast.parse(driver)
    ast.parse(prefix_driver)
    selected = []
    selected_names = []
    constants = ('MASK', 'START', 'END', 'DATA', 'PROFILE_WORDS')
    fnames = ('need', 'identity', 'json_bytes', 'word', 'put', 'fixture', 'oracle', 'cases')
    for node in ast.parse(prefix_driver).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in constants:
                selected.append(node)
                selected_names.append(name)
        elif isinstance(node, ast.FunctionDef) and node.name in fnames:
            selected.append(node)
            selected_names.append(node.name)
    need(tuple(selected_names) == constants + fnames, 'original thirteen selected pure definitions')
    selected_digest = hashlib.sha256(ast.dump(ast.Module(body=selected, type_ignores=[]),
                                             annotate_fields=True, include_attributes=False).encode()).hexdigest()
    need(selected_digest == '05cb7b50e4226f207e332e22b265d1ff94bbcff867d33c39b0cb44ce369e70e5', 'original prefix AST selection fingerprint')
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(x.name for x in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module)
    need(imported == {'pathlib', 'collections', 'argparse', 'ast', 'gzip', 'hashlib', 'json', 'struct', 'sys', 'time', 'types'}, 'driver only fixed standard-library imports')
    export_calls = [x for x in ast.walk(tree) if isinstance(x, ast.Call)
                    and isinstance(x.func, ast.Attribute) and x.func.attr == 'call_export']
    need(len(export_calls) == 1 and isinstance(export_calls[0].args[0], ast.Name)
         and export_calls[0].args[0].id == 'EXPORT', 'only closed public HIA call in original driver')
    text = driver.decode()
    need("EXPORT = '" + ENTRY + "'" in text
         and 'exec(compile(core, module.__file__, \'exec\'), module.__dict__)' in text
         and "program = module.parse_program(source)" in text, 'original same-verified-source model loading')
    need("failure_path.unlink()" in text and 'write_verified(failure_path, pretty_bytes(report))' in text
         and 'if created:\n            path.unlink(missing_ok=True)' in text, 'original failed-output cleanup inspected')
    return {'frozen_dependencies': len(deps), 'unchanged_data_prefix_functions': 9,
            'unchanged_mlock_scalar_functions': 1, 'inverse_verified_plan_helpers': 6,
            'selected_prefix_ast_sha256': selected_digest,
            'project_python_executed_by_reviewer': False, 'native_metadata_qualification_added': False,
            'reviewed_driver_failure_cleanup': 'write_verified clears unverified/partial output; main clears unverified PASS before FAILED write'}


def main():
    global WORK, MODEL, OUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input-root', type=Path, required=True,
                        help='Restored frozen component root containing model-01, inputs, generated, tools and model-inputs.')
    parser.add_argument('--output', type=Path, required=True, help='Fresh directory for this data-only review.json.')
    args = parser.parse_args()
    WORK = args.input_root.resolve()
    MODEL = WORK / 'model-01'
    OUT = args.output.resolve()
    need(WORK.is_dir() and MODEL.is_dir(), 'restored input root')
    need(not OUT.exists(), 'fresh review output directory')
    OUT.mkdir(parents=True)
    ledger = {}
    def read(path):
        need(path.is_file() and not path.is_symlink(), 'ordinary input file: ' + str(path))
        raw = path.read_bytes()
        ledger[str(path)] = identity(raw)
        return raw
    bound = {}
    for name, git in PINS.items():
        raw = read(MODEL / name)
        need(identity(raw)['git_blob'] == git, 'fixed original bytes: ' + name)
        if name != 'cases.jsonl.gz':
            bound[name] = raw
    report = json.loads(bound['report.json'])
    need(report['status'] == 'PASS' and report['schema'] == 'heptakernel.brk-mlock-admission-source-model.v1', 'one original successful receipt')
    need(set(report['artifacts']) == set(PINS) - {'report.json'}, 'all seven original outputs in report inventory')
    for name, wanted in report['artifacts'].items():
        need(ledger[str(MODEL / name)] == wanted, 'original artifact full identity: ' + name)
    for name, info in report['fixed_inputs'].items():
        recorded_path = Path(info['path'])
        relative = recorded_path.relative_to(RECORDED_WORK)
        raw = read(WORK / relative)
        need(identity(raw) == info['identity'] and raw == bound['inputs/' + name], 'original input and snapshot still equal: ' + name)
    source = bound['inputs/admission.hepta']
    abi, proof = json.loads(bound['inputs/abi.json']), json.loads(bound['inputs/proof.json'])
    need(proof['abi'] == identity(bound['inputs/abi.json']), 'proof ABI identity')
    binding = source_binding(read, source, abi, proof, bound['inputs/driver.py'], bound['inputs/prefix-oracle-original-driver.py'])
    functions, blocks, source_counts = static_inventory(source)
    need(report['source'] == identity(source) and report['model'] == identity(bound['inputs/source-model.py'])
         and report['driver'] == identity(bound['inputs/driver.py']), 'subject/model/driver bound in raw report')
    need(report['source_structure']['functions'] == 19, 'reported source structure')
    for name in ('native_subject_entries', 'provider_entries', 'provider_doubles', 'native_library_loads',
                 'compiler_calls', 'linker_calls', 'guest_executions', 'actual_brk_plan_provider_calls'):
        need(report[name] == 0, 'original explicit zero counter: ' + name)
    need(report['VM_route_interpreted'] is False and report['runtime_activation'] is False
         and report['plan_fixture_generation_is_python_integer_oracle'] is True
         and report['full_linux_acceptance'] == 'HOLD', 'original qualification boundaries')
    # Inspect the reviewer's own AST to reject accidental project execution paths.
    own = read(Path(__file__))
    own_tree = ast.parse(own)
    prohibited = {'exec', 'eval', 'compile', '__import__', 'call_export', 'parse_program', 'Machine',
                  'CDLL', 'PyDLL', 'Popen', 'system', 'run', 'check_call', 'check_output'}
    for node in ast.walk(own_tree):
        if isinstance(node, ast.Call):
            name = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else '')
            need(name not in prohibited, 'review is data/static only: ' + name)
    categories, statuses, reasons, decisions, aggregate_branches = Counter(), Counter(), Counter(), Counter(), Counter()
    steps = roots = guards = plans = scalars = budgets = aliases = retained = 0
    largest_steps = largest_depth = largest_static_depth = 0
    names, mutations, spans = set(), set(), set()
    per_delta, alias_statuses, no_growth_statuses = Counter(), Counter(), Counter()
    complete_hash = hashlib.sha256()
    ordered_hash = hashlib.sha256()
    decoded_bytes = count = wrapping = maximum_limit_budget = invalid_cap_unlocked = 0
    generated = iter(fixtures())
    with gzip.open(MODEL / 'cases.jsonl.gz', 'rb') as stream:
        for raw in stream:
            complete_hash.update(raw)
            decoded_bytes += len(raw)
            row = json.loads(raw)
            fixture = next(generated, None)
            need(fixture is not None, 'no extra trace row')
            name, p, c, cap, alias, category, facts = fixture
            need(name not in names, 'unique declared case')
            names.add(name)
            need((row['case'], row['category'], row['facts'], row['cap_ipc_lock'], row['readonly_alias_offset'])
                 == (name, category, facts, cap, alias), 'exact ordered fixture identity: ' + name)
            status, info = expectation(p, c, cap)
            need(type(row['actual_status']) is int and row['actual_status'] == row['expected_status'] == status
                 and row['expectation'] == info, 'independent complete numeric/plan relation: ' + name)
            need(row['ordinary_source_model_only'] is True, 'original scope flag')
            left, right = bytes(range(32)), bytes(range(255, 223, -1))
            if alias is None:
                expected_allocations = {'policy': left + p + right, 'context': left + c + right}
                views = [{'label': 'policy', 'storage': 'policy', 'start': 32, 'length': len(p), 'mutable': False},
                         {'label': 'context', 'storage': 'context', 'start': 32, 'length': len(c), 'mutable': False}]
            else:
                need(c[alias:alias + len(p)] == p, 'complete overlapping read-only roots')
                expected_allocations = {'shared': left + c + right}
                views = [{'label': 'policy', 'storage': 'shared', 'start': 32 + alias, 'length': len(p), 'mutable': False},
                         {'label': 'context', 'storage': 'shared', 'start': 32, 'length': len(c), 'mutable': False}]
            need(row['views'] == views and set(row['allocations']) == set(expected_allocations), 'exact root/view/guard layout: ' + name)
            for label, expected_allocation in expected_allocations.items():
                allocation = row['allocations'][label]
                saved = bytes.fromhex(allocation['complete_before_hex'])
                need(saved == expected_allocation, 'full fixture byte reconstruction: ' + name + '/' + label)
                need(allocation['before'] == allocation['after'] == identity(saved)
                     and allocation['complete_bytes_equal'] is True, 'saved complete-after observation/identity and unchanged guards')
                roots += len(saved) - 64
                guards += 64
            receipt = row['receipt']
            structural_depth = check_receipt(receipt, functions, blocks)
            check_paths(receipt, p, c, cap, status, info)
            count += 1
            statuses[str(status)] += 1
            categories[category] += 1
            reasons[info['reason']] += 1
            aggregate_branches.update(receipt['branch_counts'])
            steps += receipt['steps']
            largest_steps = max(largest_steps, receipt['steps'])
            largest_depth = max(largest_depth, receipt['maximum_call_depth'])
            largest_static_depth = max(largest_static_depth, structural_depth)
            plans += info['expected_plan_match_calls']
            scalars += info['expected_mlock_scalar_calls']
            budgets += info['expected_mlock_budget_blocks']
            aliases += alias is not None
            retained += category.startswith('retained-prefix:')
            wrapping += info.get('page_addition_wrapped', False)
            maximum_limit_budget += info.get('expected_mlock_budget_blocks', 0) and info.get('memlock_soft_bytes') == MAX
            invalid_cap_unlocked += (info['reason'] == 'growth-Boolean-encoding-refusal' and info.get('def_locked') == 0)
            if 'plan_decision' in info:
                decisions[str(info['plan_decision'])] += 1
            if 'plan_mutation_word' in facts:
                mutations.add((facts['plan_mutation_word'], facts['plan_mutation_bit']))
                need(status == 138 and info['expected_mlock_scalar_calls'] == 0, 'each isolated plan-bit fault refuses before scalar')
            if category == 'all-growth-spans-and-byte-rounding':
                spans.add(facts['growth_pages'])
                per_delta[str(facts['soft_byte_delta']) + ':' + str(status)] += 1
            if category == 'non-growth-and-query-do-not-call-mlock':
                need(info['expected_mlock_scalar_calls'] == 0, 'non-growth does not evaluate capability/budget')
                no_growth_statuses[str(status)] += 1
            if alias is not None:
                alias_statuses[str(status)] += 1
            ordered_hash.update(compact({'case': name, 'policy': identity(p), 'context': identity(c),
                                         'cap': cap, 'alias': alias, 'category': category, 'facts': facts,
                                         'expected_status': status, 'expectation': info}))
    need(next(generated, None) is None, 'no missing trace rows')
    need(count == 2474 and retained == 739 and aliases == 7, 'complete original campaign size and attribution')
    need(mutations == {(field, bit) for field in range(16) for bit in range(64)}
         and spans == set(range(1, 65)), 'all 1024 plan bits and 64 admitted heap spans')
    need(per_delta == Counter({'-1:2': 64, '0:0': 64, '1:0': 64}), 'unsigned page budget at every tested span boundary')
    need(ordered_hash.hexdigest() == report['ordered_case_inventory_sha256']
         == report['prepared_inventory']['ordered_case_inventory_sha256'], 'complete canonical ordered inventory hash')
    need(decoded_bytes == report['full_trace']['decoded_bytes'] == 222258329
         and complete_hash.hexdigest() == report['full_trace']['decoded_sha256'], 'all gzip decompressed bytes/lines bound')
    aggregates = {'source_model_calls': count, 'completed_model_calls': count,
                  'status_counts': dict(statuses), 'category_counts': dict(categories),
                  'reason_counts': dict(reasons), 'branch_counts': dict(aggregate_branches),
                  'plan_decision_counts_after_prefix': dict(decisions),
                  'observed_plan_match_calls': plans, 'observed_mlock_scalar_calls': scalars,
                  'observed_mlock_budget_blocks': budgets, 'plan_bit_cases_executed': len(mutations),
                  'growth_page_spans_executed': sorted(spans), 'steps_total': steps,
                  'maximum_case_steps': largest_steps, 'maximum_call_depth': largest_depth,
                  'complete_root_bytes_compared': roots, 'redzone_bytes_compared': guards}
    for name, value in aggregates.items():
        need(report[name] == value, 'all raw report counters recomputed: ' + name)
    prepared = report['prepared_inventory']
    for name, value in {'cases': count, 'retained_prefix_cases': retained,
                        'expected_status_counts': dict(statuses), 'category_counts': dict(categories),
                        'plan_decision_counts_after_prefix': dict(decisions),
                        'expected_mlock_scalar_calls': scalars, 'expected_mlock_budget_blocks': budgets,
                        'readonly_alias_cases': aliases, 'plan_bit_cases': len(mutations),
                        'growth_page_spans': sorted(spans), 'HIA_calls': 0}.items():
        need(prepared[name] == value, 'independent regenerated fixture inventory: ' + name)
    for path, wanted in ledger.items():
        need(identity(Path(path).read_bytes()) == wanted, 'final exact input readback: ' + path)
    result = {
        'schema': 'heptakernel.brk-mlock-admission-saved-model-independent-review.v1',
        'status': 'PASS', 'blocking_findings': [],
        'method': 'Independent integer predicate and full fixture reconstruction; pure static source/AST and saved-count conservation. No project Python or HIA execution.',
        'original_raw_report': ledger[str(MODEL / 'report.json')],
        'restoration_root': str(WORK),
        'recorded_original_root': str(RECORDED_WORK),
        'original_compressed_trace': ledger[str(MODEL / 'cases.jsonl.gz')],
        'source_binding': binding, 'static_source_counts': source_counts,
        'independently_checked_original_counts': aggregates,
        'complete_trace_decoded_bytes': decoded_bytes,
        'complete_trace_decoded_sha256': complete_hash.hexdigest(),
        'ordered_inventory_sha256': ordered_hash.hexdigest(),
        'scope_attribution': {
            'original_attempts_and_source_returns': count, 'retained_prefix_cases': retained,
            'new_cases': count - retained, 'readonly_alias_returns': aliases,
            'new_reviewer_HIA_entries': 0, 'new_reviewer_project_module_loads': 0,
            'new_reviewer_compiler_linker_native_provider_library_guest_entries': 0,
            'original_planner_or_provider_calls': 0,
            'actual_plan_generation': 'ordinary Python fixture relation; no successful real planner history is inferred',
            'full_linux_acceptance': 'HOLD', 'runtime_activation': False},
        'additional_boundary_checks': {
            'all_16_plan_words_all_64_bits': len(mutations),
            'growth_span_counts': sorted(spans),
            'all_span_limit_rounding_statuses': dict(per_delta),
            'page_addition_wrap_cases_entering_budget': wrapping,
            'maximum_soft_limit_cases_still_entering_budget': maximum_limit_budget,
            'invalid_capability_encoding_refused_even_when_unlocked': invalid_cap_unlocked,
            'nongrowth_category_status_counts': dict(no_growth_statuses),
            'readonly_alias_status_counts': dict(alias_statuses),
            'largest_active_static_call_graph_depth': largest_static_depth,
            'receipt_checks': ['exact closed function/block set', 'all opcode multiplicities from source blocks',
                               'CALL/entry/return conservation', 'all branch/edge incoming conservation',
                               'step accounting', 'depth bounded by active static graph',
                               'zero stores and loans', 'byte-load census',
                               'exact public/prefix-gate, scalar and plan-index branch partitions',
                               'first mismatch stops plan scan; exact plan scans all sixteen words',
                               'all aggregate fields compared with raw report and prepared inventory']},
        'observations': [
            'Prefix admission is byte-accurate and precedes plan classification, including shrink/same-page and raw request zero.',
            'All sixteen words bind to the original plan formulas, retaining the full u64 request and epoch; decision4 is skipped by mlock but remains an original planner refusal.',
            'Growth uses page-rounded span bytes, not requested-current or an already shifted count; bytes and MEMLOCK bytes each shift by12 before the modulo64 page sum comparison.',
            'Invalid capability encoding is refused before the unlocked/capable fast paths; values are supplied facts, not a credential authentication operation.',
            'Every saved complete-before allocation and guard equals separately regenerated bytes. Recorded after identities and complete equality observations agree, and fixed helper source contains no stores.',
            'The old active runtime is unchanged. Source-model coverage does not establish native/compiler, MM lifetime, owner, physical capacity or real placement qualification.'
        ],
        'limitations': [
            'This audits the one original saved campaign; it does not rerun the original interpreter, prefix oracle, driver, source, composed VM or any provider.',
            'Per-case access_event_sha256 is preserved and format-checked, not independently recomputed from ordered read events. Total read/operation and CFG/call counts are independently checked.',
            'The transcript retains complete before bytes and after identity/equality observations, not a second complete after-hex payload. This review validates saved observations, not current process memory.',
            'The finite fixture set is not exhaustive over all64-bit inputs; no theorem about the complete machine architecture or deployed syscall implementation is claimed.'
        ],
        'input_files': ledger, 'final_input_files_reread': len(ledger), 'reviewer': identity(own)}
    payload = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    destination = OUT / 'review.json'
    try:
        with destination.open('xb') as stream:
            stream.write(payload)
        need(destination.read_bytes() == payload, 'review exact final self-read')
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    print(json.dumps({'status': 'PASS', 'review': identity(payload), 'cases_checked': count,
                      'new_HIA_calls': 0, 'new_native_calls': 0}, sort_keys=True))


if __name__ == '__main__':
    main()
