#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile two fixed HIA sources twice with their fixed original producers.

This adapter invokes compilers only. It never invokes a native prelink, linker,
subject, provider, shared-library loader or guest. Source/ABI/review identities,
complete original toolchain inventories and complete output layouts are bound.
Original source, compiler, profile observers and allowlists remain unchanged.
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

FRAME_ADAPTER_SHA = 'fcb3fee19e3b70fe4e8b2b82d9d7530012a6eb124a4cc4ec1192d553cacc5aa5'
SOURCE_DELIVERY_SHA = 'fa342327fb53f367da0fbc8fadf22bcf878aaac382916a0bf9aa196bdcfd123d'
OWNER_ORIGINAL_REPORT_SHA = '98b8062e34f950e832d4a70c9a0dbed9cf3afd4b88162957221f89e2a2a5c494'
SELECTION_SHA = 'b9150506d5d096eccf5ddb9f812d71669b8c17729a1ef7c74bdc71d8492dafc9'
VIEWS_SHA = '58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4'
VIEWS_BYTES = 810457
REVIEW_SHA = 'f98a47efc3e058ca8438aade17837fa6b9a4cfa23e7ccbb591feb5b51875ee66'
FIXED = {
    'ordinary': ('src/disk_init_brk_data_admission.hepta',
                 '4fd8463a2ab81f3ca9a76a7a6055aa321123e64eeeccae020e6530f348386cc8',
                 'compatibility/disk-init-brk-data-admission-abi.json',
                 '7daf0d7354cb2a2aaa533c65490b820832ba133dd43fa09738baf1931b957c21'),
    'vm': ('src/disk_init_brk_data_vm_frame.hepta',
           '72514cae608d1cdbb3ff65714e8abf37125b4274dfaa9a2f6269b89e94ce6217',
           'compatibility/disk-init-brk-data-vm-frame-abi.json',
           '7c49bd3ed85dd92f144b279b8f42f879efa2d743fdb68adce43f411c972ca122'),
}


def need(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def read(path, digest=None):
    need(path.is_file() and not path.is_symlink(), 'nonregular input: ' + str(path))
    raw = path.read_bytes()
    if digest is not None:
        need(identity(raw)['sha256'] == digest, 'input identity: ' + str(path))
    return raw


def save(path, raw, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(mode)
    need(path.read_bytes() == raw, 'saved bytes differ: ' + str(path))


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def frame_functions(raw):
    """Extract complete fixed definitions, without importing/executing main."""
    names = {'need', 'identity', 'fixed', 'canonical', 'write_new', 'verify_toolchain',
             'pure_observer', 'source_signatures', 'canonical_object', 'compiler_call'}
    constants = {'PROFILES', 'SCALAR_SHA', 'ELF_HEADER', 'SECTION', 'SYMBOL',
                 'TYPE_IDS', 'EFFECT_BITS'}
    tree = ast.parse(raw)
    nodes = []
    seen_functions, seen_constants = set(), set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            nodes.append(node)
            seen_functions.add(node.name)
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in constants:
                nodes.append(node)
                seen_constants.add(node.targets[0].id)
    need(seen_functions == names and seen_constants == constants, 'fixed helper definition set')
    namespace = dict(Path=Path, ast=ast, hashlib=hashlib, json=json, re=re, struct=struct,
                     subprocess=subprocess, time=time)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), '<fixed-frame-compiler-functions>', 'exec'), namespace)
    return namespace


def views_inventory(root, prior):
    expected = prior['compiler_inputs']
    need(len(expected) == 43, 'original views file count')
    paths = list(root.rglob('*'))
    need(not any(p.is_symlink() for p in paths), 'views toolchain symlink')
    need({p.relative_to(root).as_posix() for p in paths if p.is_file()} == set(expected),
         'complete views toolchain inventory')
    result = {}
    for name, item in expected.items():
        raw = read(root / name, item['sha256'])
        ident = identity(raw)
        need(ident == {k: item[k] for k in ident}, 'original views member changed: ' + name)
        result[name] = ident
    release = json.loads(read(root / 'report.json'))
    lock = json.loads(read(root / 'inputs/compatibility/hia-link-views-toolchain-lock.json'))
    need(release['status'] == 'PASS' and release['native_successor_rebuilds'] == 3
         and release['all_four_native_executables_byte_identical'] is True
         and release['compiler_sha256'] == lock['compiler_sha256'] == VIEWS_SHA
         and release['producer_sha256'] == lock['native_producer_sha256']
         and release['source_and_producer_reread_unchanged'] is True, 'original views qualification')
    for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
        need(result[name]['bytes'] == VIEWS_BYTES and result[name]['sha256'] == VIEWS_SHA,
             'fixed original views producer')
    seed, successor = read(root / 'candidate/candidate-seed.hepta'), read(root / 'candidate/candidate-self.hepta')
    need(identity(seed)['sha256'] == lock['seed_source_sha256'] == release['seed_source_sha256']
         and identity(successor)['sha256'] == lock['compiler_source_sha256'] == release['compiler_source_sha256'],
         'original views compiler source identities')
    left, right = seed.split(b'\n', 1), successor.split(b'\n', 1)
    need(len(left) == len(right) == 2 and left[1] == right[1]
         and left[0].decode() == lock['native_producer_input_header']
         and right[0].decode() == lock['self_rebuild_input_header'],
         'original views compiler complete body and headers')
    return result


def ordinary_observation_abi(abi):
    """Describe the already authored singleton record for the generic reader.

    The original ABI file is preserved unchanged. This in-memory observation
    shape neither changes its record nor feeds a modified source to a compiler.
    """
    need(abi['export'] == 'native_disk_init_brk_data_admission'
         and abi['parameters'] == ['readbuf', 'readbuf'], 'ordinary source arguments')
    row = abi['metadata']['export']
    need(row == {'parameters': [6, 6], 'result': 3, 'effects': 10, 'call_sites': 0},
         'fixed readonly ordinary signature')
    need((abi['metadata']['contract'], abi['metadata']['magic'], abi['metadata']['section'],
          abi['metadata']['records'], abi['metadata']['expected_bytes']) ==
         (1, 'HIALVW01', '.hia.abi', 1, 352), 'ordinary authored metadata')
    return {**abi, 'metadata': {'contract': 1, 'magic': 'HIALVW01', 'section': '.hia.abi',
        'records': 1, 'external_calls': 0, 'expected_metadata_bytes': 352,
        'source_export_order': [abi['export']], 'source_import_order': [],
        'exports': {abi['export']: row}, 'imports': {}}}


def inventory(root):
    return {p.relative_to(root).as_posix(): {**identity(read(p)),
            'mode': stat.S_IMODE(p.stat().st_mode)}
            for p in sorted(root.rglob('*')) if p.is_file() and p != root / 'report.json'}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--workspace', type=Path, required=True)
    ap.add_argument('--review', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, 'invoke with Python -I -S -B')
    need(REVIEW_SHA != '0' * 64, 'independent source review is not frozen')
    base, output = args.workspace.resolve(), args.output.absolute()
    need(not output.exists(), 'output directory must be new')
    output.mkdir(parents=True)
    report = {'schema': 'heptakernel.brk-data-original-objects.v1', 'status': 'STARTED',
              'commands': [], 'profiles': {}, 'inputs': {}, 'scope': {'linker_calls': 0,
              'native_prelink_entries': 0, 'subject_entries': 0, 'provider_entries': 0,
              'library_loads': 0, 'guest_executions': 0, 'source_model_entries': 0,
              'runtime_activation': False, 'full_linux_acceptance': 'HOLD'}}
    fixed_inputs = {}
    try:
        def take(path, digest=None):
            raw = read(path, digest)
            fixed_inputs[str(path)] = identity(raw)
            return raw
        adapter_path = base / 'frame-object-compile-work/tools/check_disk_init_shared_frame_objects.py'
        helper_raw = take(adapter_path, FRAME_ADAPTER_SHA)
        helper = frame_functions(helper_raw)
        review_raw = take(args.review, REVIEW_SHA)
        source_review = json.loads(review_raw)
        need(source_review['schema'] == 'heptakernel.brk-data-admission-independent-static-review.v1'
             and source_review['status'] == 'STATIC_SOURCE_REVIEW_PASS'
             and source_review['blocking_findings'] == [], 'independent source review result')
        source_root = base / 'brk-admission-source-work/generated'
        catalog_path = base / 'brk-admission-source-work/source-delivery-manifest.json'
        catalog_raw = take(catalog_path, SOURCE_DELIVERY_SHA)
        catalog = json.loads(catalog_raw)
        need(len(catalog['files']) == 14 and catalog['source_model_calls'] == 0,
             'original author-only source delivery')
        for item in catalog['files']:
            path = Path(item['local_path'])
            raw = take(path, item['sha256'])
            need(identity(raw) == {k: item[k] for k in ('bytes', 'sha256', 'git_blob')},
                 'complete authored source identity')
            save(output / 'inputs/authored' / item['repo_path'], raw)
        prior_raw = take(base / 'task-owner-original-compile-01/report.json', OWNER_ORIGINAL_REPORT_SHA)
        prior = json.loads(prior_raw)
        need(prior['status'] == 'PASS' and prior['native_compilations'] == 2, 'historical views receipt')
        views_root = base / 'mm-policy-payload-compile-toolchain/link-views-compiler'
        views_before = views_inventory(views_root, prior)
        selection_raw = take(base / 'restored-frame-toolchains-49924428696/selection.json', SELECTION_SHA)
        selection = json.loads(selection_raw)
        need(selection['source_commit'] == '255dbe3992576596bbbf57732f1fc01cb13714db'
             and selection['run_id'] == 49768412257 and selection['artifact_id'] == 17003328898,
             'fixed VM toolchain source lineage')
        selected = [p for p in selection['profiles'] if p['profile'] == 'vm']
        need(len(selected) == 1, 'one VM toolchain selection')
        vm_root = base / 'restored-frame-toolchains-49924428696/retained' / selected[0]['archive_prefix']
        vm_before = helper['verify_toolchain'](vm_root, selected[0], 'vm')
        for name, raw in [('frame-functions.py', helper_raw), ('source-review.json', review_raw),
                          ('source-delivery.json', catalog_raw), ('original-views-receipt.json', prior_raw),
                          ('toolchain-selection.json', selection_raw), ('adapter.py', Path(__file__).read_bytes())]:
            save(output / 'inputs' / name, raw)
        for profile in ('ordinary', 'vm'):
            source_name, source_sha, abi_name, abi_sha = FIXED[profile]
            source, abi_raw = take(source_root / source_name, source_sha), take(source_root / abi_name, abi_sha)
            abi = json.loads(abi_raw)
            folder = output / profile
            folder.mkdir()
            if profile == 'ordinary':
                observed_abi = ordinary_observation_abi(abi)
                config = {'source_profile': 'hepta.hia.program.link-views.v1', 'contract': 1,
                          'section': '.hia.abi', 'magic': 'HIALVW01', 'records': 1,
                          'external_calls': 0, 'exports': 1, 'producer': VIEWS_SHA}
                compiler_root, original_files = views_root, views_before
                need(abi['source_counts']['functions'] == 9 and abi['source_counts']['calls'] == 72
                     and abi['all_paths_write_zero_bytes'] is True, 'ordinary source counts')
                observer = None
            else:
                observed_abi = abi
                config = {**helper['PROFILES']['vm'], 'records': 17, 'exports': 6}
                compiler_root, original_files = vm_root, vm_before
                need(abi['source_counts']['functions'] == 81 and abi['source_counts']['calls'] == 670,
                     'composed source counts')
                observer, scalar_raw, observer_raw = helper['pure_observer'](vm_root, config)
                save(folder / 'inputs/scalar-reader.py', scalar_raw)
                save(folder / 'inputs/profile-reader.py', observer_raw)
            signatures = helper['source_signatures'](source, observed_abi, config)
            binary_raw = read(compiler_root / 'compiler-rebuilt-2', config['producer'])
            binary = folder / 'inputs/original-compiler'
            save(binary, binary_raw, 0o500)
            state = {'source': identity(source), 'source_abi': identity(abi_raw),
                     'expected_signatures': signatures, 'original_compiler': identity(binary_raw),
                     'original_toolchain_root': str(compiler_root),
                     'original_toolchain_files': original_files,
                     'source_argument_words': sum(2 if p in (6, 7) else 1 for p in
                        observed_abi['metadata']['exports'][observed_abi['metadata']['source_export_order'][-1]]['parameters'])}
            report['profiles'][profile] = state
            first = helper['compiler_call'](binary, source, folder, profile + '-compile-1', report)
            second = helper['compiler_call'](binary, source, folder, profile + '-compile-2', report)
            need(first == second, 'two complete compiler outputs differ')
            save(folder / 'original.o', first)
            state['object'] = identity(first)
            state['complete_outputs_identical'] = True
            state['canonical_layout'] = helper['canonical_object'](first, observed_abi['metadata'], config)
            state['original_profile_observer'] = observer(first, **signatures) if observer else None
            state['ordinary_metadata_complete_readback'] = profile == 'ordinary'
            need(read(binary, config['producer']) == binary_raw, 'invoked compiler changed')
        need(views_inventory(views_root, prior) == views_before, 'views toolchain changed')
        need(helper['verify_toolchain'](vm_root, selected[0], 'vm') == vm_before, 'VM toolchain changed')
        for path, ident in fixed_inputs.items():
            need(identity(read(Path(path))) == ident, 'frozen input changed after compile')
        need(Path(__file__).read_bytes() == read(output / 'inputs/adapter.py'), 'adapter changed')
        need(len(report['commands']) == 4 and all(r.get('started') and r.get('exit_code') == 0
                                               for r in report['commands']), 'four actual compiler calls')
        for command in report['commands']:
            for stream in ('stdout', 'stderr'):
                path = Path(command['cwd']) / (command['label'] + '.' + stream)
                need(identity(read(path)) == command[stream], 'original command stream changed')
        for profile, state in report['profiles'].items():
            need(identity(read(output / profile / 'original.o')) == state['object'],
                 'saved original object changed')
            for number in (1, 2):
                need(identity(read(output / profile / (profile + '-compile-' + str(number) + '.stdout')))
                     == state['object'], 'original object no longer equals a compiler output')
        report['actual_original_compiler_calls'] = 4
        report['original_command_streams_reread_unchanged'] = True
        report['inputs'] = fixed_inputs
        report['all_inputs_reread'] = True
        report['original_toolchain_files_reread'] = 43 + 555
        report['artifacts'] = inventory(output)
        need(report['artifacts'] == inventory(output), 'output changed during final inventory')
        report['status'] = 'PASS'
        save(output / 'report.json', json_bytes(report))
        print(json.dumps({'status': 'PASS', 'actual_original_compiler_calls': 4,
                          'objects': {k: v['object'] for k, v in report['profiles'].items()},
                          'subject_entries': 0, 'linker_calls': 0}))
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
            save(output / 'report.json', json_bytes(report))
        except BaseException:
            try:
                (output / 'report.json').unlink(missing_ok=True)
            except OSError:
                pass
        raise


if __name__ == '__main__':
    main()
