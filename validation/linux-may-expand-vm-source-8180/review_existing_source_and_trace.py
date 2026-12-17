#!/usr/bin/env python3
"""Independent source/AST and saved-data audit; no project code is imported.

This reads the previously saved source-model transcript. It never instantiates
the source interpreter, calls an HIA function, or invokes a compiler or tool.
The integer predicate below is a direct Boolean projection of the pinned C
function. Expected counters are algebraic sums over statically counted blocks,
not a second execution of the authored HIA program.
"""
from pathlib import Path
from collections import Counter
import ast
import gzip
import hashlib
import json
import re
import struct

BASE = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
WORK = BASE / 'vm-expand-source-work'
MODEL = WORK / 'model-01'
OUT = BASE / 'vm-expand-independent-review'
U64 = (1 << 64) - 1
ENTRY = 'native_linux_may_expand_vm'
READER = 'vm_expand_read_word'
PINS = {
    'inputs/linux_may_expand_vm.hepta': 'b21c2cdbc7211d5837d206454f5d8c11a96a2adf',
    'inputs/driver.py': '4bcca7951676cd4efdc9609abe19db3fde2e3b5b',
    'inputs/source-model.py': '17640f77dd5ccaeb1a67042ca2006145cf1b286d',
    'inputs/linux-mmap.c': '4bf26b0f1e6e36dc089cfa8abd90b015a943fd77',
    'inputs/brk-data-source.hepta': '5475f38c9feb2a88aeb4843bc3d260ecaa99e7f7',
    'inputs/original-views-lock.json': '7e6827c207e0cb5755d9f49c5389c14a1163dc3e',
    'inputs/component.md': 'a9711d48415ff27c13338a4802302faf599bfdb4',
    'abi.json': 'b169856fcbaf2172203c4154ca8898dd74466426',
    'source-proof.json': '0f4a4d3ad17692d661e943958bb34cd6dc7fc2f8',
    'cases.jsonl.gz': '890479ebe68db02a7bf14d55804d31becda1158f',
}
REPORT_SHA = 'd1c6be2dddefbdde22fd1b2e049982a40ef87ed5dea55e4e6b959d8ecd3b87ea'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def function(raw, name):
    at = raw.index(b'fn ' + name.encode() + b'(')
    end = raw.index(b'\nend\n', at) + len(b'\nend\n')
    return raw[at:end]


def fixture_inventory():
    """Reconstruct declared fixture bytes without calling the driver generator."""
    pairs = ((0, 0), (0, 1), (1, 0), (1, 1), (1, 2), (1023, 1), (1024, 1),
             ((1 << 32) - 1, 1), (1 << 32, 1), ((1 << 52) - 1, 1),
             (1 << 52, 0), (1 << 63, 1 << 63), (U64 - 1, 1),
             (U64 - 1, 2), (U64, 0), (U64, 1), (U64, 2))
    rows = []
    def limits(n):
        possible = [0, 1, 4095, 4096, 4097, 8191, 8192, U64]
        if n < (1 << 52):
            possible += [n * 4096 + x for x in (-1, 0, 1, 4095)]
        return sorted(set(x for x in possible if 0 <= x <= U64))
    def add(category, name, fields):
        rows.append((category, name, struct.pack('<8Q', *fields)))
    for index, (total, count) in enumerate(pairs):
        for limit in limits((total + count) & U64):
            for data in range(2):
                for override in range(2):
                    add('address', f'address-{index}-{limit}-{data}-{override}',
                        (total, count, limit, 2, 0, 0, data, override))
    for index, (used, count) in enumerate(pairs):
        after = (used + count) & U64
        hard = [0, U64]
        if after < (1 << 52):
            hard += [after * 4096 + x for x in (-1, 0, 4095)]
        for soft in limits(after):
            for maximum in sorted(set(x for x in hard if 0 <= x <= U64)):
                for override in range(2):
                    add('data', f'data-{index}-{soft}-{maximum}-{override}',
                        ((1 << 64) - count if count else 0, count, 0,
                         used, soft, maximum, 1, override))
    baseline = (0, 1, 4096, 0, 4096, 8192, 1, 0)
    for field in range(8):
        for bit in range(64):
            words = list(baseline)
            words[field] ^= 1 << bit
            add('single_bit', f'word-{field}-bit-{bit}', words)
    for field in (6, 7):
        for value in (2, 3, 255, 256, 1 << 32, 1 << 63, U64):
            for address_limit in (0, U64):
                words = list(baseline)
                words[field], words[2] = value, address_limit
                add('invalid_fact', f'fact-{field}-{value}-{address_limit}', words)
    for size in (0, 1, 7, 8, 47, 48, 55, 56, 63, 65, 72, 128):
        rows.append(('record_shape', f'length-{size}',
                     bytes((size + i * 37) % 256 for i in range(size))))
    need(len(rows) == 2444 and len({r[1] for r in rows}) == 2444, 'fixture inventory')
    return rows


def predicate_and_trace_shape(raw):
    """Closed arithmetic projection and its finite high-level branch partition."""
    blocks = ['shape']
    branches = {}
    reads = []
    def decision(block, fact):
        branches[ENTRY + '.' + block + (':true' if fact else ':false')] = 1
        return fact
    if not decision('shape', len(raw) == 64):
        blocks.append('denied')
        return 0, 'record_length', False, blocks, branches, reads
    t, n, a, d, soft, hard, data, override = struct.unpack('<8Q', raw)
    blocks.append('encoding')
    reads.extend((48, 56))
    if not decision('encoding', data in (0, 1) and override in (0, 1)):
        blocks.append('denied')
        return 0, 'Boolean_encoding', False, blocks, branches, reads
    total_after = (t + n) & U64
    data_after = (d + n) & U64
    as_ok = total_after <= (a >> 12)
    soft_ok = data_after <= (soft >> 12)
    zero_exception = soft == 0 and data_after <= (hard >> 12)
    # This Boolean expression is independent of the driver's nested oracle.
    numeric = int(as_ok and (not data or soft_ok or zero_exception or override == 1))
    diagnostic = bool(as_ok and data and not soft_ok and not zero_exception)
    blocks.append('address')
    reads.extend((0, 8, 16))
    if not decision('address', as_ok):
        reason = 'address_limit'
    else:
        blocks.append('data_kind')
        if not decision('data_kind', data == 1):
            reason = 'non_data_mapping'
        else:
            blocks.append('data_budget')
            reads.extend((24, 32))
            if not decision('data_budget', not soft_ok):
                reason = 'data_soft_limit'
            else:
                blocks.append('soft_zero')
                if decision('soft_zero', soft == 0):
                    blocks.append('hard_budget')
                    reads.append(40)
                    decision('hard_budget', data_after <= (hard >> 12))
                if zero_exception:
                    reason = 'zero_soft_hard_exception'
                else:
                    blocks.append('ignored')
                    decision('ignored', override == 1)
                    reason = 'diagnostic_override' if override else 'diagnostic_refusal'
    blocks.append('allowed' if numeric else 'denied')
    return numeric, reason, diagnostic, blocks, branches, reads


def static_blocks(source):
    blocks, fn, block = {}, None, None
    for line in source.decode().splitlines():
        if line.startswith('fn '):
            fn = line[3:line.index('(')]
        elif line.startswith('block '):
            block = fn + '.' + line[6:line.index('(')]
            need(block not in blocks, 'duplicate block')
            blocks[block] = Counter()
        elif match := re.fullmatch(r'  (?:\w+:\w+|_) = ([\w.]+)\(.*', line):
            blocks[block][match.group(1)] += 1
    return blocks


def main():
    observed_files = {}
    def read(path):
        need(path.is_file() and not path.is_symlink(), 'regular input: ' + str(path))
        raw = path.read_bytes()
        observed_files[str(path)] = identity(raw)
        return raw
    report_raw = read(MODEL / 'report.json')
    need(identity(report_raw)['sha256'] == REPORT_SHA, 'fixed report bytes')
    report = json.loads(report_raw)
    need(report['status'] == 'PASS', 'existing successful result')
    raw = {name: read(MODEL / name) for name in PINS}
    for name, pin in PINS.items():
        need(identity(raw[name])['git_blob'] == pin, 'pinned source/artifact: ' + name)
        need(identity(raw[name]) == report['artifacts'][name], 'artifact identity: ' + name)
    need(set(report['artifacts']) == set(PINS), 'complete model artifact inventory')
    need({p.relative_to(MODEL).as_posix() for p in MODEL.rglob('*') if p.is_file()}
         == set(PINS) | {'report.json'}, 'no unbound model files')
    for name, item in report['inputs'].items():
        need(identity(raw['inputs/' + name]) == {k: item[k] for k in ('bytes', 'sha256', 'git_blob')},
             'input snapshot identity')
        need(read(Path(item['path'])) == raw['inputs/' + name], 'original input complete bytes')

    source = raw['inputs/linux_may_expand_vm.hepta']
    need(source.endswith(b'\n') and b'\r' not in source and b'\n\n' not in source,
         'canonical nonblank source')
    need(source.startswith(b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(native_linux_may_expand_vm)\n'),
         'closed public profile')
    need(b'fn native_linux_may_expand_vm(observation:readbuf) -> (u32) effects(read,trap) entry(shape)\n' in source,
         'exact public signature')
    reader = function(source, READER)
    old_reader = function(raw['inputs/brk-data-source.hepta'], 'brk_read_word')
    need(reader.replace(b'fn vm_expand_read_word(', b'fn brk_read_word(', 1) == old_reader,
         'complete reader reverse rename')
    blocks = static_blocks(source)
    value_statements = sum(sum(x.values()) for x in blocks.values())
    # The unchanged model's structure counter includes every block terminator.
    statements = value_statements + len(blocks)
    operations = sorted({op for values in blocks.values() for op in values})
    calls = [json.loads(x)['function'] for x in re.findall(rb'call\([^\n]*\) (\{[^\n]+\})', source)]
    structure = {'functions': len(re.findall(rb'^fn ', source, re.M)), 'blocks': len(blocks),
                 'statements': statements, 'internal_call_sites': len(calls),
                 'imports': len(re.findall(rb'^imports\(', source, re.M)), 'operations': operations}
    need(structure == report['structure'] and structure['functions'] == 2
         and structure['blocks'] == 14 and statements == 70 and calls == [READER] * 8,
         'complete source structure')
    need('buffer.store' not in operations and not any(x.startswith('borrow.') or x == 'loan.end' for x in operations),
         'no store/loan operations')
    abi = json.loads(raw['abi.json'])
    proof = json.loads(raw['source-proof.json'])
    need(abi['source_sha256'] == identity(source)['sha256'] and abi['source_structure'] == structure
         and abi['parameters'] == ['readbuf'] and abi['root_bytes'] == [64]
         and abi['machine_argument_words'] == 2 and abi['effects'] == ['read', 'trap']
         and abi['result'] == 'u32' and abi['imports'] == [], 'ABI/source relation')
    need(abi['metadata'] == {'contract': 1, 'expected_metadata_bytes': 352,
         'exports': {ENTRY: {'call_sites': 0, 'effects': 10, 'parameters': [6], 'result': 3}},
         'external_calls': 0, 'imports': {}, 'magic': 'HIALVW01', 'records': 1,
         'section': '.hia.abi', 'source_export_order': [ENTRY], 'source_import_order': []},
         'declared original views metadata expectation')
    need(proof['source'] == identity(source) and proof['original_reader'] == identity(old_reader)
         and proof['adapted_reader'] == identity(reader) and proof['structure'] == structure,
         'source proof identity fields')
    need(proof['original_linux_file'] == identity(raw['inputs/linux-mmap.c'])
         and proof['original_source_model'] == identity(raw['inputs/source-model.py'])
         and proof['original_views_lock'] == identity(raw['inputs/original-views-lock.json'])
         and proof['reader_inverse_rename_complete_equal'] is True
         and proof['source_model_replaced_or_modified'] is False
         and proof['compiler_rules_modified'] is False, 'complete lineage proof claims')
    for field, name in (('source', 'linux_may_expand_vm.hepta'), ('driver', 'driver.py'),
                        ('core', 'source-model.py'), ('original_linux', 'linux-mmap.c')):
        need(report[field] == identity(raw['inputs/' + name]), 'top-level input binding')
    need(report['trace']['compressed'] == identity(raw['cases.jsonl.gz'])
         and report['trace']['decoded_cases'] == 2444
         and report['all_inputs_reread_unchanged'] is True, 'trace and source readback claims')

    linux = raw['inputs/linux-mmap.c'].decode()
    begin = linux.index('bool may_expand_vm(')
    end = linux.index('\nvoid vm_stat_account(', begin)
    linux_function = linux[begin:end]
    linux_tokens = re.sub(r'\s+', ' ', linux_function)
    for required in ('mm->total_vm + npages > rlimit(RLIMIT_AS) >> PAGE_SHIFT',
                     'is_data_mapping_vma_flags(vma_flags) && mm->data_vm + npages > rlimit(RLIMIT_DATA) >> PAGE_SHIFT',
                     'rlimit(RLIMIT_DATA) == 0 && mm->data_vm + npages <= rlimit_max(RLIMIT_DATA) >> PAGE_SHIFT',
                     'if (!ignore_rlimit_data) return false;'):
        need(required in linux_tokens, 'original Linux relation term')
    need(linux_tokens.index('RLIMIT_AS') < linux_tokens.index('is_data_mapping_vma_flags')
         < linux_tokens.index('pr_warn_once') < linux_tokens.index('if (!ignore_rlimit_data)'),
         'original Linux ordering')
    driver_ast = ast.parse(raw['inputs/driver.py'])
    core_ast = ast.parse(raw['inputs/source-model.py'])
    imported = {n.module if isinstance(n, ast.ImportFrom) else a.name
                for n in ast.walk(driver_ast) if isinstance(n, (ast.Import, ast.ImportFrom))
                for a in (n.names if isinstance(n, ast.Import) else [None])}
    need(imported == {'pathlib', 'collections', 'argparse', 'gzip', 'hashlib', 'json', 'struct', 'sys', 'types'},
         'driver standard-library-only imports')
    need(len([n for n in ast.walk(driver_ast) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
              and n.func.id == 'exec']) == 1, 'one fixed source-model definition loader')
    need(b'exec(compile(core, module.__file__, \'exec\'), module.__dict__)' in raw['inputs/driver.py'],
         'same verified raw model bytes loaded without import cache')
    for forbidden in ('ctypes', 'mmap', 'subprocess', 'os.system', 'Popen', 'CDLL', 'dlsym'):
        need(forbidden not in imported, 'unexpected execution import')

    expected_fixtures = fixture_inventory()
    totals = {name: Counter() for name in ('categories', 'statuses', 'reasons', 'branches')}
    total_steps = maximum_steps = maximum_depth = allocation_bytes = warning_branches = 0
    decoded = gzip.decompress(raw['cases.jsonl.gz'])
    need(len(decoded) == report['trace']['decoded_bytes'] == 5064080
         and hashlib.sha256(decoded).hexdigest() == report['trace']['decoded_sha256'],
         'complete decoded trace bytes')
    lines = decoded.splitlines(keepends=True)
    need(len(lines) == len(expected_fixtures) == 2444 and all(x.endswith(b'\n') for x in lines),
         'complete line inventory')
    for index, (line, fixture) in enumerate(zip(lines, expected_fixtures)):
        row = json.loads(line)
        category, name, observation = fixture
        need((row['category'], row['case']) == (category, name), 'ordered fixture identity')
        prefix = (0, 1, 7, 31)[index % 4]
        before = bytes.fromhex(row['complete_before_hex'])
        surrounding = bytes((j * 61 + index) % 256 for j in range(prefix + len(observation) + 37))
        expected_before = surrounding[:prefix] + observation + surrounding[prefix + len(observation):]
        need(before == expected_before and (row['view_start'], row['view_length']) == (prefix, len(observation)),
             'complete fixture/root/prefix/suffix bytes')
        need(row['before'] == row['after'] == identity(before) and row['complete_allocation_equal'] is True,
             'saved full allocation before/after observations')
        answer, reason, warning, path, branches, offsets = predicate_and_trace_shape(observation)
        need(row['actual'] == row['expected'] == answer and row['oracle_reason'] == reason
             and row['diagnostic_branch'] is warning, 'independent Boolean projection')
        n = len(offsets)
        entries = Counter({ENTRY + '.' + name: 1 for name in path})
        if n:
            entries.update({READER + '.start': n, READER + '.loop': 9 * n,
                            READER + '.byte': 8 * n, READER + '.done': n})
            branches[READER + '.loop:true'] = 8 * n
            branches[READER + '.loop:false'] = n
        operation_counts = Counter()
        for block, visits in entries.items():
            operation_counts.update({op: count * visits for op, count in blocks[block].items()})
        expected_steps = 1 + n + 2 * sum(entries.values()) + sum(operation_counts.values())
        accesses = b''.join(f'read:observation:{prefix + at + k}:{observation[at + k]}\n'.encode('ascii')
                            for at in offsets for k in range(8))
        receipt = row['receipt']
        expected_receipt = {'steps': expected_steps, 'step_limit': 20000,
             'maximum_call_depth': 2 if n else 1, 'call_depth_limit': 4,
             'function_entries': {ENTRY: 1, **({READER: n} if n else {})},
             'block_entries': dict(entries), 'operation_counts': dict(operation_counts),
             'branch_counts': branches, 'buffer_byte_reads': {'observation': 8 * n} if n else {},
             'buffer_byte_writes': {}, 'written_positions': {}, 'loans_created': 0, 'loans_ended': 0,
             'access_event_sha256': hashlib.sha256(accesses).hexdigest()}
        need(receipt == expected_receipt, 'complete independently derived saved receipt: ' + name)
        totals['categories'][category] += 1
        totals['statuses'][str(answer)] += 1
        totals['reasons'][reason] += 1
        totals['branches'].update(branches)
        total_steps += expected_steps
        maximum_steps = max(maximum_steps, expected_steps)
        maximum_depth = max(maximum_depth, expected_receipt['maximum_call_depth'])
        allocation_bytes += len(before)
        warning_branches += int(warning)
    for key, value in totals.items():
        need(dict(value) == report[key], 'whole-trace aggregate: ' + key)
    need(total_steps == report['total_model_steps'] == 2227888
         and maximum_steps == report['maximum_steps'] == 1172
         and maximum_depth == report['maximum_call_depth'] == 2
         and allocation_bytes == report['complete_allocation_bytes_checked'] == 270455
         and warning_branches == report['would_reach_diagnostic_branch'] == 830,
         'all counter totals')
    need(report['source_model_calls'] == 2444 and report['runtime_activation'] is False
         and report['full_linux_acceptance'] == 'HOLD', 'qualification limits')
    for key in ('compiler_calls', 'linker_calls', 'native_entries', 'provider_entries', 'guest_runs',
                'byte_stores', 'diagnostic_messages_emitted'):
        need(report[key] == 0, 'forbidden promotion: ' + key)
    for path, before in observed_files.items():
        need(identity(Path(path).read_bytes()) == before, 'final full input readback')
    result = {'schema': 'heptakernel.linux-may-expand-vm-independent-static-review.v1',
        'status': 'STATIC_SOURCE_AND_SAVED_TRACE_REVIEW_PASS', 'blocking_findings': [],
        'source': identity(source), 'driver': identity(raw['inputs/driver.py']),
        'original_model': identity(raw['inputs/source-model.py']), 'raw_report': identity(report_raw),
        'trace': identity(raw['cases.jsonl.gz']), 'source_structure': structure,
        'independent_source_value_statements': value_statements,
        'independent_source_terminators': len(blocks),
        'reviewer_correction': 'The first readonly reviewer counted only 56 value statements. The pinned model counts these plus 14 terminators as 70 statements. Only this independent reviewer count was corrected; original source, model, driver and evidence are unchanged.',
        'independently_recomputed': {key: dict(value) for key, value in totals.items()},
        'cases_read': len(lines), 'decoded_bytes': len(decoded), 'total_saved_model_steps': total_steps,
        'complete_allocation_bytes_reconstructed': allocation_bytes,
        'complete_per_case_receipts_match': True, 'read_access_order_and_values_recomputed': True,
        'raw_records_and_u64_values_parsed_with_python_integers': True,
        'warning_branch_projection': warning_branches, 'actual_messages_emitted': 0,
        'reader_complete_reverse_rename': True, 'all_original_inputs_and_outputs_reread': True,
        'files_read': observed_files,
        'review_execution': {'project_modules_imported': 0, 'source_model_calls': 0,
                            'compiler_calls': 0, 'linker_calls': 0, 'native_entries': 0,
                            'provider_entries': 0, 'library_loads': 0, 'guest_runs': 0},
        'limits': ['Saved observations and source-only derivation; no new execution of the HIA source.',
                   'The 2,444 fixtures are a bounded inventory, not enumeration of the whole u64 domain.',
                   'Boolean return projection excludes pr_warn_once and its global state.',
                   'Trusted-caller record is not a real MM/accounting/rlimit/VMA/override producer.',
                   'Metadata numbers are original-profile expectations; no compiled object was produced.',
                   'No runtime, authority, MM lifetime, physical publication or full Linux acceptance.']}
    target = OUT / 'review.json'
    data = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
    created = False
    try:
        with target.open('xb') as stream:
            created = True
            stream.write(data)
        need(target.read_bytes() == data, 'independent review write/readback')
    except BaseException:
        if created:
            target.unlink(missing_ok=True)
        raise
    print(json.dumps({'status': result['status'], 'review': identity(data), 'cases': len(lines),
                      'review_source_model_calls': 0, 'originals_read': len(observed_files)}, sort_keys=True))


if __name__ == '__main__':
    main()
