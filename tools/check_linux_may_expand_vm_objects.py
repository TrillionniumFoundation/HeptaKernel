#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe two runs of the original views compiler on one fixed readonly source.

Only the fixed original compiler is invoked. No linker, native prelink,
provider, subject, shared library, VM route or guest is invoked. The adapter
reuses complete original observation functions without changing validators,
source, metadata rules, compiler locks or capability/effect declarations.
"""
from pathlib import Path
import argparse
import ast
import hashlib
import json
import re
import stat
import struct
import subprocess
import sys
import time

BASE_ADAPTER_SHA = '85b89a193fe574f515cf28fc7df3a47af1a340f113913f543bc2926d32cdf7bd'
SOURCE_SHA = '6bb9773a7ef0a61cae13a8cc6650eb5b03334e81a8fd3f8b9fa7512fb59a987f'
SOURCE_BLOB = 'b21c2cdbc7211d5837d206454f5d8c11a96a2adf'
ABI_SHA = '1aae0dad44975f497257d606573ffb2c66d3e60b87fb10188a4772d4778c3c9f'
PROOF_SHA = '16b62c65d9e7a2a648dc3a9917328eb5a36e202720fb6bf3c1d204ee5cbcd08e'
REVIEW_SHA = '20d0a2e4d03433e40229f1fe4d95d01a79d358382dba70d836b75a47a80203bd'
MODEL_SHA = 'd1c6be2dddefbdde22fd1b2e049982a40ef87ed5dea55e4e6b959d8ecd3b87ea'
EXPORT = 'native_linux_may_expand_vm'


def extracted_helpers(raw):
    names = {'need', 'identity', 'read', 'save', 'json_bytes', 'frame_functions',
             'views_inventory', 'inventory'}
    constants = {'VIEWS_SHA', 'VIEWS_BYTES', 'OWNER_ORIGINAL_REPORT_SHA', 'FRAME_ADAPTER_SHA'}
    nodes, seen, found = [], set(), set()
    for node in ast.parse(raw).body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            nodes.append(node)
            seen.add(node.name)
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in constants:
                nodes.append(node)
                found.add(node.targets[0].id)
    if seen != names or found != constants:
        raise ValueError('complete original helper definition set')
    namespace = dict(Path=Path, ast=ast, hashlib=hashlib, json=json, re=re, stat=stat,
                     struct=struct, subprocess=subprocess, time=time)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<unchanged-brk-compiler-observers>', 'exec'), namespace)
    return namespace


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--workspace', type=Path, required=True)
    ap.add_argument('--review', type=Path, required=True)
    ap.add_argument('--model', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
            and not sys.flags.optimize and __debug__):
        raise ValueError('invoke with Python -I -S -B')
    if REVIEW_SHA == '0' * 64 or MODEL_SHA == '0' * 64:
        raise ValueError('source review and ordinary source-model evidence must be frozen first')
    base, output = args.workspace.resolve(), args.output.absolute()
    base_path = base / 'brk-admission-compile-work/tools/check_disk_init_brk_data_objects.py'
    if not base_path.is_file() or base_path.is_symlink():
        raise ValueError('original adapter must be a regular file')
    base_raw = base_path.read_bytes()
    if hashlib.sha256(base_raw).hexdigest() != BASE_ADAPTER_SHA:
        raise ValueError('original adapter identity')
    original = extracted_helpers(base_raw)
    need, identity, read, save, jb, inventory = (original[n] for n in
        ('need', 'identity', 'read', 'save', 'json_bytes', 'inventory'))
    need(not output.exists(), 'output directory must be new')
    output.mkdir(parents=True)
    fixed_inputs, saved = {}, {}
    report = {'schema': 'heptakernel.linux-may-expand-vm-original-objects.v1', 'status': 'STARTED',
              'commands': [], 'inputs': {}, 'scope': {'linker_calls': 0,
              'native_prelink_entries': 0, 'subject_entries': 0, 'provider_entries': 0,
              'library_loads': 0, 'guest_executions': 0, 'source_model_entries': 0,
              'runtime_activation': False, 'full_linux_acceptance': 'HOLD'}}
    try:
        def take(path, digest=None):
            raw = read(path, digest)
            fixed_inputs[str(path)] = identity(raw)
            return raw

        def keep(relative, raw, mode=0o600):
            path = output / relative
            save(path, raw, mode)
            saved[str(path)] = raw
            return path

        take(base_path, BASE_ADAPTER_SHA)
        own_raw = take(Path(__file__))
        helper_raw = take(base / 'frame-object-compile-work/tools/check_disk_init_shared_frame_objects.py',
                          original['FRAME_ADAPTER_SHA'])
        helper = original['frame_functions'](helper_raw)
        source_root = base / 'vm-expand-source-work/generated'
        source = take(source_root / 'src/linux_may_expand_vm.hepta', SOURCE_SHA)
        need(identity(source)['git_blob'] == SOURCE_BLOB, 'complete source blob identity')
        model_root = base / 'vm-expand-source-work/model-01'
        abi_raw = take(model_root / 'abi.json', ABI_SHA)
        proof_raw = take(model_root / 'source-proof.json', PROOF_SHA)
        abi, proof = json.loads(abi_raw), json.loads(proof_raw)
        review_raw, model_raw = take(args.review, REVIEW_SHA), take(args.model, MODEL_SHA)
        review, model = json.loads(review_raw), json.loads(model_raw)
        need(review['schema'] == 'heptakernel.linux-may-expand-vm-independent-static-review.v1'
             and review['status'] == 'STATIC_SOURCE_AND_SAVED_TRACE_REVIEW_PASS'
             and review['blocking_findings'] == [] and review['cases_read'] == 2444,
             'frozen independent complete source and saved-trace review')
        need(model['schema'] == 'heptakernel.linux-may-expand-vm-source-model.v1'
             and model['status'] == 'PASS' and model['source'] == identity(source)
             and model['source_model_calls'] == 2444 and model['byte_stores'] == 0
             and model['compiler_calls'] == model['linker_calls'] == model['native_entries'] == 0,
             'completed ordinary source-model evidence')
        need(proof['source'] == identity(source) and proof['reader_inverse_rename_complete_equal']
             and not proof['compiler_rules_modified'] and not proof['source_model_replaced_or_modified'],
             'frozen source lineage')
        for relative, ident in model['artifacts'].items():
            raw = take(model_root / relative, ident['sha256'])
            need(identity(raw) == ident, 'complete source-model artifact identity')
        need(abi['profile'] == 'hepta.hia.program.link-views.v1'
             and abi['export'] == EXPORT and abi['imports'] == []
             and abi['effects'] == ['read', 'trap'] and abi['result'] == 'u32'
             and abi['root_bytes'] == [64] and abi['machine_argument_words'] == 2
             and abi['stores'] == 0 and abi['parameters'] == ['readbuf'],
             'complete readonly source interface')
        structure = abi['source_structure']
        need(structure['functions'] == 2 and structure['blocks'] == 14
             and structure['statements'] == 70 and structure['internal_call_sites'] == 8
             and structure['imports'] == 0 and abi['source_counts'] == {'functions': 2, 'calls': 8},
             'frozen source structure')
        metadata = {'contract': 1, 'magic': 'HIALVW01', 'section': '.hia.abi',
            'records': 1, 'external_calls': 0, 'expected_metadata_bytes': 352,
            'source_export_order': [EXPORT], 'source_import_order': [],
            'exports': {EXPORT: {'parameters': [6], 'result': 3,
                                  'effects': 10, 'call_sites': 0}}, 'imports': {}}
        need(abi['metadata'] == metadata, 'complete authored single ABI record')
        observed_abi = abi
        config = {'source_profile': 'hepta.hia.program.link-views.v1', 'contract': 1,
                  'section': '.hia.abi', 'magic': 'HIALVW01', 'records': 1,
                  'external_calls': 0, 'exports': 1, 'producer': original['VIEWS_SHA']}
        signatures = helper['source_signatures'](source, observed_abi, config)
        prior_raw = take(base / 'task-owner-original-compile-01/report.json',
                         original['OWNER_ORIGINAL_REPORT_SHA'])
        prior = json.loads(prior_raw)
        need(prior['status'] == 'PASS' and prior['native_compilations'] == 2,
             'original views qualification receipt')
        compiler_root = base / 'mm-policy-payload-compile-toolchain/link-views-compiler'
        before = original['views_inventory'](compiler_root, prior)
        for name, raw in [('base-adapter.py', base_raw), ('frame-functions.py', helper_raw),
                          ('adapter.py', own_raw), ('source.hepta', source), ('source-abi.json', abi_raw),
                          ('source-proof.json', proof_raw),
                          ('source-review.json', review_raw), ('source-model.json', model_raw),
                          ('original-views-receipt.json', prior_raw)]:
            keep(Path('inputs') / name, raw)
        binary_raw = take(compiler_root / 'compiler-rebuilt-2', original['VIEWS_SHA'])
        binary = keep('inputs/original-compiler', binary_raw, 0o500)
        report['source'] = identity(source)
        report['source_abi'] = identity(abi_raw)
        report['expected_signatures'] = signatures
        report['original_compiler'] = identity(binary_raw)
        report['original_toolchain_root'] = str(compiler_root)
        report['original_toolchain_files'] = before
        report['source_argument_words'] = 2
        first = helper['compiler_call'](binary, source, output, 'compile-1', report)
        second = helper['compiler_call'](binary, source, output, 'compile-2', report)
        need(first == second, 'complete original compiler outputs differ')
        keep('original.o', first)
        report['object'] = identity(first)
        report['complete_outputs_identical'] = True
        report['canonical_layout'] = helper['canonical_object'](first, metadata, config)
        report['ordinary_metadata_complete_readback'] = True
        need(original['views_inventory'](compiler_root, prior) == before,
             'original complete toolchain changed')
        for path, ident in fixed_inputs.items():
            need(identity(read(Path(path))) == ident, 'original input changed: ' + path)
        for path, raw in saved.items():
            need(read(Path(path)) == raw, 'saved original input/output changed: ' + path)
        need(len(report['commands']) == 2 and all(c.get('started') and c.get('exit_code') == 0
                                               for c in report['commands']), 'two actual original compiler calls')
        for command in report['commands']:
            for stream in ('stdout', 'stderr'):
                p = Path(command['cwd']) / (command['label'] + '.' + stream)
                need(identity(read(p)) == command[stream], 'original command stream changed')
        for index in (1, 2):
            need(read(output / ('compile-' + str(index) + '.stdout')) == first,
                 'saved original object differs from compiler stdout')
        report['actual_original_compiler_calls'] = 2
        report['original_command_streams_reread_unchanged'] = True
        report['inputs'] = fixed_inputs
        report['all_inputs_reread'] = True
        report['original_toolchain_files_reread'] = 43
        report['artifacts'] = inventory(output)
        need(report['artifacts'] == inventory(output), 'output changed during final inventory')
        report['status'] = 'PASS'
        save(output / 'report.json', jb(report))
        print(json.dumps({'status': 'PASS', 'actual_original_compiler_calls': 2,
                          'object': report['object'], 'subject_entries': 0, 'linker_calls': 0}))
    except BaseException as exc:
        report.update(status='FAILED', error_type=type(exc).__name__, error=str(exc), inputs=fixed_inputs)
        try:
            (output / 'report.json').unlink(missing_ok=True)
        except OSError as secondary:
            report['prior_report_cleanup_error'] = str(secondary)
        try:
            report['artifacts'] = inventory(output)
        except BaseException as secondary:
            report['inventory_error_type'] = type(secondary).__name__
            report['inventory_error'] = str(secondary)
        try:
            save(output / 'report.json', jb(report))
        except BaseException:
            try:
                (output / 'report.json').unlink(missing_ok=True)
            except OSError:
                pass
        raise


if __name__ == '__main__':
    main()
