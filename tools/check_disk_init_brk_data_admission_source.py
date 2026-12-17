#!/usr/bin/env python3
"""Bounded bytearray-only model of the closed brk data admission source.

The composed VM and all providers remain unexecuted. HIA is parsed, never
evaluated as Python. The exact original source model is loaded from verified
bytes directly, without a .pyc/import cache or any modifications.
"""
from pathlib import Path
from collections import Counter
import argparse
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
DATA = 0x40004000
EXPORT = 'native_disk_init_brk_data_admission'
CORE_SHA = 'df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b'
SOURCE_SHA = '4fd8463a2ab81f3ca9a76a7a6055aa321123e64eeeccae020e6530f348386cc8'
ABI_SHA = '7daf0d7354cb2a2aaa533c65490b820832ba133dd43fa09738baf1931b957c21'
PROOF_SHA = '2e0768773488043768f7b539386e53ac844823153822fab077d5114307f370ab'
PROFILE_WORDS = {0: int.from_bytes(b'HKVMC002', 'little'), 8: 2, 184: 752, 192: 8736,
                 200: 16928, 208: 2048, 216: 24576, 224: START, 232: END, 240: 5184,
                 248: 0, 256: int.from_bytes(b'HKVMR002', 'little'), 264: 2, 376: 0}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def write_verified_receipt(path, raw):
    """Retain only self-read bytes; remove only this call's unverified file."""
    created = False
    try:
        with path.open('xb') as stream:
            created = True
            stream.write(raw)
        path.chmod(0o600)
        need(path.read_bytes() == raw, 'receipt exact-byte self-read')
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise


def word(raw, offset):
    return struct.unpack_from('<Q', raw, offset)[0]


def put(raw, offset, value):
    struct.pack_into('<Q', raw, offset, value & MASK)


def fixture(current=START + 23, end_data=DATA + 0x123, soft=MASK, requested=None,
            anonymous=5, heap=None, byte_epoch=None, default_locked=0):
    heap = (1 if current == START else 2) if heap is None else heap
    byte_epoch = max(3, heap) if byte_epoch is None else byte_epoch
    global_epoch = (anonymous + heap - 1) & MASK
    active = (anonymous - 1) & 1
    payload_words = [3549752701481208136, 1, DATA, end_data, START, START,
                     3544415723411556680, 1, byte_epoch, START, current, END, START, END,
                     soft, MASK, MASK, MASK, global_epoch, anonymous, heap, active, 0, default_locked]
    payload = bytearray(struct.pack('<24Q', *payload_words))
    context = bytearray(40960)
    for offset, value in PROFILE_WORDS.items():
        put(context, offset, value)
    context[752:816] = payload[48:112]
    for offset, value in [(272, anonymous), (280, active), (360, global_epoch),
                          (368, (current - START + 4095) // 4096), (384, 0), (392, 12),
                          (400, current + 1 if requested is None else requested),
                          (8192, int.from_bytes(b'HKVM0001', 'little')), (8200, 1), (8208, anonymous), (8216, 64),
                          (8736, int.from_bytes(b'HKVM0001', 'little')), (8744, 1), (8752, heap), (8760, 64)]:
        put(context, offset, value)
    return bytes(payload), bytes(context)


def oracle(payload, context):
    """Independent integer/record oracle derived from the fixed contracts."""
    if len(payload) != 192 or len(context) != 40960:
        return 128, 'root-shape'
    p = struct.unpack('<24Q', payload)
    if not (p[0] == 3549752701481208136 and p[1] == 1 and p[2] == DATA
            and DATA <= p[3] <= START and p[4] == START and p[5] == START):
        return 133, 'ELF-accounting-format'
    magic, version, epoch, minimum, current, ceiling, arena_start, arena_end = p[6:14]
    if not (magic == 3544415723411556680 and version == 1 and epoch > 0
            and arena_start % 4096 == arena_end % 4096 == 0
            and 4096 <= arena_start < arena_end <= (1 << 47) - 4096
            and arena_end - arena_start <= 262144
            and arena_start <= minimum <= current <= ceiling <= arena_end
            and minimum == arena_start == START and arena_end == END):
        return 129, 'brk-state-format'
    if p[14] > p[15] or p[16] > p[17]:
        return 130, 'limit-pair-format'
    global_epoch, anonymous, heap, active = p[18:22]
    if not (anonymous > 0 and heap > 0 and anonymous + (heap - 1) <= MASK
            and global_epoch == anonymous + (heap - 1) and active == (anonymous - 1) % 2
            and heap <= epoch and (heap != 1 or current == START)):
        return 131, 'mapping-epoch-format'
    if p[23] not in (0, 1):
        return 132, 'locking-format-only'
    if any(word(context, offset) != expected for offset, expected in PROFILE_WORDS.items()):
        return 135, 'v2-context-projection'
    if word(context, 384) != 0:
        return 136, 'normalized-phase'
    if word(context, 392) != 12:
        return 137, 'normalized-number'
    if payload[48:112] != context[752:816]:
        return 134, 'complete-brk-state-binding'
    if not (p[18] == word(context, 360) and p[19] == word(context, 272) == word(context, 8208)
            and p[20] == word(context, 8752) and p[21] == word(context, 280)
            and word(context, 368) == (current - p[4] + 4095) // 4096):
        return 134, 'current-mapping-projection-binding'
    requested = word(context, 400)
    if requested < minimum:
        return 1, 'raw-minimum'
    used = (requested - p[4] + p[3] - p[2]) & MASK
    if p[14] != MASK and used > p[14]:
        return 1, 'finite-data-bytes'
    return 0, 'raw-preflight-admitted'


def cases():
    # A low/non-page-aligned finite limit must still be applied to a same-page
    # change or a shrink; the original preflight is not replaced by a delta test.
    serial = 0
    for current_delta in (0, 23, 4096):
        for data_bytes in (0, 0x123, 0x4000):
            current = START + current_delta
            requested_values = sorted({0, START - 1, START, START + 1, max(0, current - 1), current,
                                       current + 1, START + 4096, END, END + 1, 1 << 63, MASK})
            for requested in requested_values:
                used = (requested - START + data_bytes) & MASK
                limits = sorted({0, max(0, used - 1), used, min(MASK, used + 1), MASK - 1, MASK})
                for soft in limits:
                    payload, context = fixture(current=current, end_data=DATA + data_bytes, soft=soft, requested=requested)
                    yield f'numeric-{serial:04d}', payload, context, None, 'raw-numeric-boundary'
                    serial += 1
    payload, context = fixture()
    for index in range(24):
        for bit in (0, 63):
            changed = bytearray(payload)
            put(changed, index * 8, word(changed, index * 8) ^ (1 << bit))
            yield f'payload-word-{index:02d}-bit-{bit}', bytes(changed), context, None, 'every-payload-field'
    for byte in range(64):
        changed = bytearray(context)
        changed[752 + byte] ^= 1
        yield f'brk-byte-stale-{byte:02d}', payload, bytes(changed), None, 'every-brk-state-byte'
    for offset in (360, 272, 8208, 8752, 280, 368):
        for bit in (0, 63):
            changed = bytearray(context)
            put(changed, offset, word(changed, offset) ^ (1 << bit))
            yield f'projection-{offset}-bit-{bit}', payload, bytes(changed), None, 'mapping-projection'
    for offset in PROFILE_WORDS:
        changed = bytearray(context)
        put(changed, offset, word(changed, offset) ^ 1)
        yield f'context-profile-{offset}', payload, bytes(changed), None, 'every-context-marker'
    for offset in (384, 392):
        for value in (1, 2, 1 << 32, MASK):
            changed = bytearray(context)
            put(changed, offset, value)
            yield f'request-{offset}-{value}', payload, bytes(changed), None, 'full-u64-request-fields'
    changed = bytearray(context)
    put(changed, 392, (1 << 32) | 12)
    yield 'number-high-bits-not-masked', payload, bytes(changed), None, 'full-u64-request-fields'
    for offset in range(408, 448, 8):
        changed = bytearray(context)
        put(changed, offset, MASK)
        yield f'unused-argument-{offset}', payload, bytes(changed), None, 'unused-brk-arguments'
    for size in (0, 1, 191, 193):
        changed = (payload + b'\xa5' * 193)[:size]
        yield f'payload-size-{size}', changed, context, None, 'exact-root-shape'
    for size in (0, 1, 40959, 40961):
        changed = (context + b'\xa5')[:size]
        yield f'context-size-{size}', payload, changed, None, 'exact-root-shape'
    for name, anonymous, heap, byte_epoch, current in [
            ('max-anonymous-empty-heap', MASK, 1, MASK, START),
            ('max-heap', 1, MASK, MASK, START + 23),
            ('mapping-addition-overflow', 2, MASK, MASK, START + 23),
            ('heap-generation-zero', 5, 0, 3, START + 23),
            ('anonymous-generation-zero', 0, 2, 3, START + 23),
            ('heap-ahead-of-byte-epoch', 5, 4, 3, START + 23),
            ('initial-heap-nonempty', 5, 1, 3, START + 23)]:
        p, c = fixture(current=current, anonymous=anonymous, heap=heap, byte_epoch=byte_epoch)
        yield name, p, c, None, 'epoch-boundary'
    for locked in (0, 1):
        p, c = fixture(default_locked=locked)
        pp = bytearray(p)
        put(pp, 176, MASK)
        yield f'locking-facts-do-not-add-mlock-check-{locked}', bytes(pp), c, None, 'scope-boundary'
    # Concrete ordering witnesses with multiple simultaneous errors.
    for name, changes_p, changes_c in [
            ('ELF-before-brk', [(0, 0), (48, 0)], []),
            ('brk-before-limits', [(48, 0), (112, 1), (120, 0)], []),
            ('limits-before-epoch', [(112, 1), (120, 0), (160, 0)], []),
            ('epoch-before-locking', [(160, 0), (184, 2)], []),
            ('format-before-context', [(184, 2)], [(0, 0)]),
            ('context-before-phase', [], [(0, 0), (384, 1)]),
            ('phase-before-number', [], [(384, 1), (392, 0)]),
            ('number-before-stale', [], [(392, 0), (784, START)]),
            ('stale-before-numeric', [(112, 0)], [(784, START), (400, MASK)])]:
        pp, cc = bytearray(payload), bytearray(context)
        for at, val in changes_p:
            put(pp, at, val)
        for at, val in changes_c:
            put(cc, at, val)
        yield name, bytes(pp), bytes(cc), None, 'admission-order'
    # Readonly aliases are legal source-model inputs. There is no mutbuf here.
    for offset in (2048, 8720, 0):
        combined = bytearray(context)
        combined[offset:offset + 192] = payload
        yield f'readonly-overlap-{offset}', payload, bytes(combined), offset, 'readonly-alias-contract'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    need(not args.output.exists(), 'fresh output required')
    sources = {}

    def read(name, path, expected):
        raw = path.read_bytes()
        need(path.is_file() and not path.is_symlink() and identity(raw)['sha256'] == expected, 'fixed input: ' + name)
        sources[name] = {'path': str(path), 'identity': identity(raw), 'raw': raw}
        return raw

    root = args.root
    core = read('source-model.py', root / 'inputs/tools/check_mm_policy_source_model.py', CORE_SHA)
    source = read('admission.hepta', root / 'generated/src/disk_init_brk_data_admission.hepta', SOURCE_SHA)
    abi = read('abi.json', root / 'generated/compatibility/disk-init-brk-data-admission-abi.json', ABI_SHA)
    proof = read('proof.json', root / 'generated/compatibility/disk-init-brk-data-admission-source-proof.json', PROOF_SHA)
    own = Path(__file__).read_bytes()
    sources['driver.py'] = {'path': str(Path(__file__)), 'identity': identity(own), 'raw': own}
    module = types.ModuleType('_fixed_original_brk_data_model')
    module.__file__ = '<same-verified-17640f77-model-bytes>'
    sys.modules[module.__name__] = module
    exec(compile(core, module.__file__, 'exec'), module.__dict__)
    program = module.parse_program(source)
    need(program.exports == (EXPORT,) and 'native_disk_init_brk_syscall' not in program.functions
         and 'native_disk_init_brk_data_syscall' not in program.functions, 'closed ordinary program only')
    need(json.loads(abi)['source_sha256'] == SOURCE_SHA
         and json.loads(proof)['sources']['src/disk_init_brk_data_admission.hepta'] == identity(source), 'ABI/proof source identity')
    args.output.mkdir(parents=True)
    for name, entry in sources.items():
        p = args.output / 'inputs' / name
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open('xb') as stream:
            stream.write(entry['raw'])
        p.chmod(0o600)
        need(p.read_bytes() == entry['raw'], 'snapshot self-read')
    report = {'schema': 'heptakernel.brk-data-admission-source-model.v1', 'status': 'STARTED',
              'source': identity(source), 'model': identity(core), 'driver': identity(own),
              'native_subject_entries': 0, 'provider_entries': 0, 'native_library_loads': 0,
              'compiler_calls': 0, 'linker_calls': 0, 'guest_executions': 0,
              'VM_route_interpreted': False, 'provider_doubles': 0, 'runtime_activation': False,
              'full_linux_acceptance': 'HOLD'}
    trace_path = args.output / 'cases.jsonl.gz'
    model_calls = 0
    counts, categories, reasons, branches = Counter(), Counter(), Counter(), Counter()
    steps_total = max_steps = max_depth = checked_bytes = checked_guards = 0
    decoded_hash = hashlib.sha256()
    decoded_bytes = 0
    started = time.monotonic()
    names_seen = set()
    try:
        with trace_path.open('xb') as raw_trace:
            with gzip.GzipFile(filename='', mode='wb', fileobj=raw_trace, mtime=0, compresslevel=9) as trace:
                for name, p, c, alias, category in cases():
                    need(name not in names_seen, 'unique case identity')
                    names_seen.add(name)
                    expected, reason = oracle(p, c)
                    left, right = bytes(range(32)), bytes(range(255, 223, -1))
                    if alias is None:
                        allocations = {'policy': bytearray(left + p + right), 'context': bytearray(left + c + right)}
                        views = [module.View(allocations['policy'], 32, len(p), False, 'policy'),
                                 module.View(allocations['context'], 32, len(c), False, 'context')]
                        desc = [{'label': 'policy', 'storage': 'policy', 'start': 32, 'length': len(p), 'mutable': False},
                                {'label': 'context', 'storage': 'context', 'start': 32, 'length': len(c), 'mutable': False}]
                    else:
                        allocations = {'shared': bytearray(left + c + right)}
                        views = [module.View(allocations['shared'], 32 + alias, 192, False, 'policy'),
                                 module.View(allocations['shared'], 32, 40960, False, 'context')]
                        desc = [{'label': 'policy', 'storage': 'shared', 'start': 32 + alias, 'length': 192, 'mutable': False},
                                {'label': 'context', 'storage': 'shared', 'start': 32, 'length': 40960, 'mutable': False}]
                        need(bytes(allocations['shared'][32 + alias:32 + alias + 192]) == p, 'alias fixture root')
                    before = {key: bytes(value) for key, value in allocations.items()}
                    machine = module.Machine(program, step_limit=120000, depth_limit=16)
                    model_calls += 1
                    actual = machine.call_export(EXPORT, views)
                    receipt = machine.receipt()
                    need(actual == expected, f'case {name}: expected {expected}, got {actual}')
                    need(receipt['buffer_byte_writes'] == {} and receipt['written_positions'] == {}
                         and receipt['operation_counts'].get('buffer.store', 0) == 0, 'zero model stores')
                    need(all(bytes(allocations[key]) == old for key, old in before.items()), 'complete input and redzone preservation')
                    need(receipt['loans_created'] == receipt['loans_ended'] == 0, 'closed source uses no loans')
                    counts[str(actual)] += 1
                    categories[category] += 1
                    reasons[reason] += 1
                    branches.update(receipt['branch_counts'])
                    steps_total += receipt['steps']
                    max_steps = max(max_steps, receipt['steps'])
                    max_depth = max(max_depth, receipt['maximum_call_depth'])
                    checked_bytes += sum(len(old) - 64 for old in before.values())
                    checked_guards += 64 * len(before)
                    record = {'case': name, 'category': category, 'oracle_reason': reason,
                              'expected_status': expected, 'actual_status': actual,
                              'readonly_alias_offset': alias, 'views': desc,
                              'allocations': {key: {'complete_before_hex': old.hex(), 'before': identity(old),
                                                    'after': identity(bytes(allocations[key])), 'complete_bytes_equal': True}
                                              for key, old in before.items()},
                              'receipt': receipt, 'ordinary_model_only': True}
                    raw = json_bytes(record)
                    trace.write(raw)
                    decoded_hash.update(raw)
                    decoded_bytes += len(raw)
                    if model_calls % 64 == 0:
                        print(json.dumps({'progress_model_calls': model_calls, 'native_subject_entries': 0}), flush=True)
        trace_path.chmod(0o600)
        replay_hash = hashlib.sha256()
        replay_bytes = replay_cases = 0
        with gzip.open(trace_path, 'rb') as replay:
            for raw in replay:
                replay_hash.update(raw)
                replay_bytes += len(raw)
                row = json.loads(raw)
                need(row['actual_status'] == row['expected_status'], 'saved case status')
                for entry in row['allocations'].values():
                    full = bytes.fromhex(entry['complete_before_hex'])
                    need(identity(full) == entry['before'] == entry['after'] and entry['complete_bytes_equal'] is True, 'saved complete allocation bytes')
                replay_cases += 1
        need(replay_hash.digest() == decoded_hash.digest() and replay_bytes == decoded_bytes and replay_cases == model_calls, 'complete trace readback')
        for name, entry in sources.items():
            need(Path(entry['path']).read_bytes() == entry['raw']
                 and (args.output / 'inputs' / name).read_bytes() == entry['raw'], 'source and input copy reread')
        need(set(counts) == {'0', '1', '128', '129', '130', '131', '132', '133', '134', '135', '136', '137'}, 'all documented status outcomes exercised')
        report.update(status='PASS', source_model_calls=model_calls, completed_model_calls=model_calls,
                      status_counts=dict(sorted(counts.items())), category_counts=dict(sorted(categories.items())),
                      oracle_reason_counts=dict(sorted(reasons.items())), branch_counts=dict(sorted(branches.items())),
                      steps_total=steps_total, maximum_case_steps=max_steps, maximum_call_depth=max_depth,
                      per_call_step_limit=120000, per_call_depth_limit=16,
                      complete_root_bytes_compared=checked_bytes, redzone_bytes_compared=checked_guards,
                      all_model_stores=0, all_call_results_matched_independent_oracle=True,
                      full_trace={'compressed': identity(trace_path.read_bytes()), 'decoded_bytes': decoded_bytes,
                                  'decoded_sha256': decoded_hash.hexdigest(), 'cases': replay_cases,
                                  'all_complete_allocation_bytes_read_back': True, 'HIA_calls_during_readback': 0},
                      source_structure=program.structure,
                      fixed_inputs={name: {'path': row['path'], 'identity': row['identity']} for name, row in sources.items()},
                      sources_and_inputs_reread=True, seconds=round(time.monotonic() - started, 6),
                      scope='Exact closed HIA source interpreted with ordinary allocated bytearrays only.',
                      limitations=['No compiled/native machine entry, provider, VM transaction, library, linker or guest was executed.',
                                   'The appended VM route is not interpreted or replaced by a double. Its success/provider/u64-return behavior is source control-flow evidence only.',
                                   'Fixtures deliberately do not claim a physically valid PMM, current task, authentic limit source or real MM lifetime/lock.',
                                   'Status0 admits only the early data/minimum relation; no mlock, VMA, capacity, physical publication or full Linux syscall qualification follows.',
                                   'The old active/exported brk route still bypasses the new inactive prefix.',
                                   'The original source interpreter remains a bounded subset model; its native compiler/range-loan semantics are not newly proved.'])
        report['artifacts'] = {p.relative_to(args.output).as_posix(): identity(p.read_bytes())
                               for p in sorted(args.output.rglob('*')) if p.is_file()}
        raw = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
        write_verified_receipt(args.output / 'report.json', raw)
    except BaseException as error:
        report.update(status='FAILED', source_model_calls=model_calls,
                      error_type=type(error).__name__, error=str(error),
                      completed_status_counts=dict(counts), seconds=round(time.monotonic() - started, 6))
        raw = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
        write_verified_receipt(args.output / 'report.json', raw)
        raise
    print(json.dumps({'status': 'PASS', 'source_model_calls': model_calls,
                      'report': identity(raw), 'native_subject_entries': 0, 'provider_entries': 0}), flush=True)


if __name__ == '__main__':
    main()
