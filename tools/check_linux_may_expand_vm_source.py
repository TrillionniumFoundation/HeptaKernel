#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe the fixed HIA VM-growth decision with the unchanged bytearray model.

This driver invokes no compiler, linker, native subject, provider, library or
guest. Its independent mathematical return oracle is the pinned Linux return
projection; diagnostic reachability is observed separately from message I/O.
"""
from pathlib import Path
from collections import Counter
import argparse
import gzip
import hashlib
import json
import struct
import sys
import types

MASK = (1 << 64) - 1
EXPORT = 'native_linux_may_expand_vm'
SOURCE_SHA = '6bb9773a7ef0a61cae13a8cc6650eb5b03334e81a8fd3f8b9fa7512fb59a987f'
CORE_SHA = 'df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b'
LINUX_SHA = '8e51fb1c10fee6943c9edc26b72952137b4098b00cc050ea1e6ade6e27197feb'
READER_SOURCE_SHA = '4fd8463a2ab81f3ca9a76a7a6055aa321123e64eeeccae020e6530f348386cc8'
LOCK_SHA = '2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def save(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        with path.open('xb') as stream:
            created = True
            stream.write(raw)
        path.chmod(0o600)
        need(path.read_bytes() == raw, 'saved complete bytes changed: ' + str(path))
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise


def function(raw, name):
    start = raw.index(b'fn ' + name.encode() + b'(')
    end = raw.index(b'\nend\n', start) + len(b'\nend\n')
    return raw[start:end]


def oracle(raw):
    if len(raw) != 64:
        return 0, 'record_length', False
    total, pages, address_bytes, data, soft, hard, data_mapping, ignore = struct.unpack('<8Q', raw)
    if data_mapping not in (0, 1) or ignore not in (0, 1):
        return 0, 'Boolean_encoding', False
    # Unsigned-long addition on the pinned x86-64/4KiB profile. There is no
    # extra RLIM_INFINITY branch in the pinned may_expand_vm function.
    address_pages = (total + pages) % (1 << 64)
    if address_pages > address_bytes // 4096:
        return 0, 'address_limit', False
    if data_mapping == 0:
        return 1, 'non_data_mapping', False
    data_pages = (data + pages) % (1 << 64)
    if data_pages <= soft // 4096:
        return 1, 'data_soft_limit', False
    if soft == 0 and data_pages <= hard // 4096:
        return 1, 'zero_soft_hard_exception', False
    return ignore, 'diagnostic_override' if ignore else 'diagnostic_refusal', True


def boundary_limits(pages):
    values = {0, 1, 4095, 4096, 4097, 8191, 8192, MASK}
    if pages <= MASK // 4096:
        exact = pages * 4096
        values.update(x for x in (exact - 1, exact, exact + 1, exact + 4095) if 0 <= x <= MASK)
    return sorted(values)


def cases():
    pairs = [(0, 0), (0, 1), (1, 0), (1, 1), (1, 2), (1023, 1),
             (1024, 1), ((1 << 32) - 1, 1), (1 << 32, 1),
             ((1 << 52) - 1, 1), (1 << 52, 0), (1 << 63, 1 << 63),
             (MASK - 1, 1), (MASK - 1, 2), (MASK, 0), (MASK, 1), (MASK, 2)]
    for number, (total, pages) in enumerate(pairs):
        for limit in boundary_limits((total + pages) & MASK):
            for data_mapping in (0, 1):
                for ignore in (0, 1):
                    yield 'address', f'address-{number}-{limit}-{data_mapping}-{ignore}', struct.pack(
                        '<8Q', total, pages, limit, 2, 0, 0, data_mapping, ignore)
    for number, (data, pages) in enumerate(pairs):
        after = (data + pages) & MASK
        soft_limits = boundary_limits(after)
        hard_limits = {0, MASK}
        if after <= MASK // 4096:
            hard_limits.update(x for x in (after * 4096 - 1, after * 4096, after * 4096 + 4095)
                               if 0 <= x <= MASK)
        for soft in soft_limits:
            for hard in sorted(hard_limits):
                for ignore in (0, 1):
                    # Make the address-space projection admit even for very
                    # large requested page counts, so wrapped data arithmetic
                    # and the hard-limit exception are actually reached.
                    yield 'data', f'data-{number}-{soft}-{hard}-{ignore}', struct.pack(
                        '<8Q', (-pages) & MASK, pages, 0, data, soft, hard, 1, ignore)
    admitted = [0, 1, 4096, 0, 4096, 8192, 1, 0]
    for field in range(8):
        for bit in range(64):
            words = admitted.copy()
            words[field] ^= 1 << bit
            yield 'single_bit', f'word-{field}-bit-{bit}', struct.pack('<8Q', *words)
    for field in (6, 7):
        for invalid in (2, 3, 255, 256, 1 << 32, 1 << 63, MASK):
            for address_limit in (0, MASK):
                words = admitted.copy()
                words[field], words[2] = invalid, address_limit
                yield 'invalid_fact', f'fact-{field}-{invalid}-{address_limit}', struct.pack('<8Q', *words)
    for length in (0, 1, 7, 8, 47, 48, 55, 56, 63, 65, 72, 128):
        yield 'record_shape', f'length-{length}', bytes((i * 37 + length) & 255 for i in range(length))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--workspace', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, 'invoke with Python -I -S -B')
    base, output = args.workspace.resolve(), args.output.absolute()
    need(not output.exists(), 'output directory must be new')
    output.mkdir(parents=True)
    report = {'schema': 'heptakernel.linux-may-expand-vm-source-model.v1', 'status': 'STARTED',
              'source_model_calls': 0, 'compiler_calls': 0, 'linker_calls': 0,
              'native_entries': 0, 'provider_entries': 0, 'guest_runs': 0,
              'runtime_activation': False, 'full_linux_acceptance': 'HOLD'}
    inputs = {}
    try:
        def take(name, path, digest=None):
            need(path.is_file() and not path.is_symlink(), 'regular input: ' + str(path))
            raw = path.read_bytes()
            if digest:
                need(identity(raw)['sha256'] == digest, 'fixed input identity: ' + name)
            inputs[name] = {'path': str(path), 'raw': raw, **identity(raw)}
            save(output / 'inputs' / name, raw)
            return raw

        own = take('driver.py', Path(__file__))
        source = take('linux_may_expand_vm.hepta',
                      base / 'vm-expand-source-work/generated/src/linux_may_expand_vm.hepta', SOURCE_SHA)
        core = take('source-model.py', base / 'brk-admission-source-work/inputs/tools/check_mm_policy_source_model.py', CORE_SHA)
        linux = take('linux-mmap.c', base / 'brk-mlock-admission-source-work/inputs/tests/linux_reference/brk_locked/mm/mmap.c', LINUX_SHA)
        predecessor = take('brk-data-source.hepta', base / 'brk-admission-source-work/generated/src/disk_init_brk_data_admission.hepta', READER_SOURCE_SHA)
        lock = take('original-views-lock.json', base / 'brk-mlock-admission-source-work/inputs/compatibility/hia-link-views-toolchain-lock.json', LOCK_SHA)
        take('component.md', base / 'vm-expand-source-work/generated/docs/linux-may-expand-vm.md')
        old_reader = function(predecessor, 'brk_read_word')
        new_reader = function(source, 'vm_expand_read_word')
        need(new_reader.replace(b'fn vm_expand_read_word(', b'fn brk_read_word(', 1) == old_reader,
             'complete reader inverse rename')
        name = '_unchanged_original_mm_policy_model_vm_expand'
        module = types.ModuleType(name)
        module.__file__ = str(output / 'inputs/source-model.py')
        sys.modules[name] = module
        exec(compile(core, module.__file__, 'exec'), module.__dict__)
        program = module.parse_program(source)
        need(program.exports == (EXPORT,) and set(program.functions) == {EXPORT, 'vm_expand_read_word'},
             'complete two-function closed source')
        need(program.functions[EXPORT].params == (('observation', 'readbuf'),)
             and program.functions[EXPORT].result == 'u32'
             and program.functions[EXPORT].effects == frozenset({'read', 'trap'}),
             'original parsed readonly interface')
        need('buffer.store' not in program.structure['operations'] and
             not any(op.startswith('borrow.') or op == 'loan.end' for op in program.structure['operations']),
             'source has no stores or borrows')
        abi = {'schema': 'heptakernel.linux-may-expand-vm-abi.v1',
               'source': 'src/linux_may_expand_vm.hepta', 'source_sha256': SOURCE_SHA,
               'profile': 'hepta.hia.program.link-views.v1', 'export': EXPORT,
               'parameters': ['readbuf'], 'root_bytes': [64], 'machine_argument_words': 2,
               'result': 'u32', 'effects': ['read', 'trap'], 'imports': [],
               'source_structure': program.structure,
               'source_counts': {'functions': 2, 'calls': program.structure['internal_call_sites']},
               'metadata': {'contract': 1, 'magic': 'HIALVW01', 'section': '.hia.abi',
                   'records': 1, 'external_calls': 0, 'expected_metadata_bytes': 352,
                   'source_export_order': [EXPORT], 'source_import_order': [],
                   'exports': {EXPORT: {'parameters': [6], 'result': 3, 'effects': 10, 'call_sites': 0}},
                   'imports': {}},
               'page_shift': 12, 'unsigned_word_bits': 64, 'stores': 0,
               'diagnostic_once_state_and_output_implemented': False,
               'supplied_record_is_not_authenticated_mm_authority': True,
               'full_linux_acceptance': 'HOLD'}
        save(output / 'abi.json', encoded(abi))
        proof = {'schema': 'heptakernel.linux-may-expand-vm-source-lineage.v1',
                 'source': identity(source), 'original_reader': identity(old_reader),
                 'adapted_reader': identity(new_reader), 'reader_inverse_rename_complete_equal': True,
                 'original_linux_file': identity(linux), 'original_source_model': identity(core),
                 'original_views_lock': identity(lock), 'structure': program.structure,
                 'source_model_replaced_or_modified': False, 'compiler_rules_modified': False}
        save(output / 'source-proof.json', encoded(proof))
        branches, statuses, reasons, categories = Counter(), Counter(), Counter(), Counter()
        unique, checked, total_steps, max_steps, max_depth, warned = set(), 0, 0, 0, 0, 0
        decoded_hash, decoded_bytes = hashlib.sha256(), 0
        trace_path = output / 'cases.jsonl.gz'
        with trace_path.open('xb') as packed:
            with gzip.GzipFile(fileobj=packed, mode='wb', filename='', mtime=0) as trace:
                for index, (category, case_name, raw) in enumerate(cases()):
                    need(case_name not in unique, 'duplicate case name')
                    unique.add(case_name)
                    expected, reason, diagnostic = oracle(raw)
                    prefix = (0, 1, 7, 31)[index % 4]
                    allocation = bytearray((i * 61 + index) & 255 for i in range(prefix + len(raw) + 37))
                    allocation[prefix:prefix + len(raw)] = raw
                    before = bytes(allocation)
                    view = module.View(allocation, prefix, len(raw), False, 'observation')
                    machine = module.Machine(program, step_limit=20000, depth_limit=4)
                    report['source_model_calls'] += 1
                    actual = machine.call_export(EXPORT, [view])
                    receipt = machine.receipt()
                    need(actual == expected, case_name + ': numeric return mismatch')
                    need((receipt['block_entries'].get(EXPORT + '.ignored', 0) == 1) == diagnostic,
                         case_name + ': diagnostic branch projection mismatch')
                    need(receipt['buffer_byte_writes'] == {} and receipt['written_positions'] == {}
                         and receipt['operation_counts'].get('buffer.store', 0) == 0,
                         case_name + ': unexpected write')
                    need(receipt['loans_created'] == receipt['loans_ended'] == 0, 'unexpected loan')
                    need(bytes(allocation) == before, case_name + ': complete allocation changed')
                    if reason == 'record_length':
                        need(receipt['buffer_byte_reads'] == {}, 'length refusal must read no record byte')
                    statuses[str(actual)] += 1
                    reasons[reason] += 1
                    categories[category] += 1
                    branches.update(receipt['branch_counts'])
                    checked += len(before)
                    total_steps += receipt['steps']
                    max_steps = max(max_steps, receipt['steps'])
                    max_depth = max(max_depth, receipt['maximum_call_depth'])
                    warned += int(diagnostic)
                    row = {'case': case_name, 'category': category, 'oracle_reason': reason,
                           'expected': expected, 'actual': actual, 'diagnostic_branch': diagnostic,
                           'view_start': prefix, 'view_length': len(raw), 'complete_before_hex': before.hex(),
                           'before': identity(before), 'after': identity(bytes(allocation)),
                           'complete_allocation_equal': True, 'receipt': receipt}
                    line = encoded(row)
                    trace.write(line)
                    decoded_hash.update(line)
                    decoded_bytes += len(line)
                    if report['source_model_calls'] % 256 == 0:
                        print(json.dumps({'source_model_calls': report['source_model_calls'], 'native_entries': 0}), flush=True)
        trace_path.chmod(0o600)
        again_hash, again_bytes, again_cases = hashlib.sha256(), 0, 0
        with gzip.open(trace_path, 'rb') as trace:
            for line in trace:
                row = json.loads(line)
                before = bytes.fromhex(row['complete_before_hex'])
                need(identity(before) == row['before'] == row['after']
                     and row['complete_allocation_equal'] is True, 'saved complete case bytes')
                need(row['actual'] == row['expected'], 'saved case result')
                again_hash.update(line)
                again_bytes += len(line)
                again_cases += 1
        need(again_hash.digest() == decoded_hash.digest() and again_bytes == decoded_bytes
             and again_cases == report['source_model_calls'], 'full case-stream readback')
        need(set(reasons) == {'record_length', 'Boolean_encoding', 'address_limit', 'non_data_mapping',
             'data_soft_limit', 'zero_soft_hard_exception', 'diagnostic_override', 'diagnostic_refusal'},
             'all specified result classes must be reached')
        for key, value in inputs.items():
            need(Path(value['path']).read_bytes() == value['raw']
                 and (output / 'inputs' / key).read_bytes() == value['raw'], 'complete fixed input reread')
        report.update(source=identity(source), core=identity(core), driver=identity(own),
                      original_linux=identity(linux), structure=program.structure,
                      statuses=dict(statuses), reasons=dict(reasons), categories=dict(categories),
                      branches=dict(branches), complete_allocation_bytes_checked=checked,
                      total_model_steps=total_steps, maximum_steps=max_steps, maximum_call_depth=max_depth,
                      would_reach_diagnostic_branch=warned, diagnostic_messages_emitted=0,
                      byte_stores=0, all_inputs_reread_unchanged=True,
                      trace={'compressed': identity(trace_path.read_bytes()), 'decoded_bytes': decoded_bytes,
                             'decoded_sha256': decoded_hash.hexdigest(), 'decoded_cases': again_cases},
                      inputs={k: {field: value[field] for field in ('path', 'bytes', 'sha256', 'git_blob')}
                              for k, value in inputs.items()})
        report['artifacts'] = {p.relative_to(output).as_posix(): identity(p.read_bytes())
                               for p in sorted(output.rglob('*')) if p.is_file()}
        need(report['artifacts'] == {p.relative_to(output).as_posix(): identity(p.read_bytes())
                                   for p in sorted(output.rglob('*')) if p.is_file()}, 'complete output reread')
        report['status'] = 'PASS'
        save(output / 'report.json', encoded(report))
        print(json.dumps({'status': 'PASS', 'source_model_calls': report['source_model_calls'],
                          'statuses': dict(statuses), 'reasons': dict(reasons), 'source': identity(source),
                          'total_model_steps': total_steps, 'native_entries': 0}), flush=True)
    except BaseException as exc:
        report.update(status='FAILED', error_type=type(exc).__name__, error=str(exc))
        try:
            (output / 'report.json').unlink(missing_ok=True)
            save(output / 'report.json', encoded(report))
        except BaseException:
            (output / 'report.json').unlink(missing_ok=True)
        raise


if __name__ == '__main__':
    main()
