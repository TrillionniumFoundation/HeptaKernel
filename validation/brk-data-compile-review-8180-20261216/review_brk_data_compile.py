#!/usr/bin/env python3
"""Independent read/AST/inventory review. Never import the reviewed adapter."""
import ast
import hashlib
import json
from pathlib import Path
import re

ROOT = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
TARGET = ROOT / 'brk-admission-compile-work/tools/check_disk_init_brk_data_objects.py'
EXPECTED = '85b89a193fe574f515cf28fc7df3a47af1a340f113913f543bc2926d32cdf7bd'


def ident(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def check(ok, text):
    if not ok:
        raise ValueError(text)


def literals(tree):
    result = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                result[node.targets[0].id] = ast.literal_eval(node.value)
            except (ValueError, TypeError):
                pass
    return result


def run():
    bound = {}
    def read(path, sha=None):
        check(path.is_file() and not path.is_symlink(), 'regular path ' + str(path))
        raw = path.read_bytes()
        value = ident(raw)
        if sha:
            check(value['sha256'] == sha, 'SHA ' + str(path))
        bound[str(path)] = value
        return raw
    raw = read(TARGET, EXPECTED)
    tree = ast.parse(raw)
    constants = literals(tree)
    imports = [ast.unparse(n) for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    check(all('ctypes' not in x and 'importlib' not in x and 'mmap' not in x for x in imports), 'native loader import')
    helper_path = ROOT / 'frame-object-compile-work/tools/check_disk_init_shared_frame_objects.py'
    helper = read(helper_path, constants['FRAME_ADAPTER_SHA'])
    helper_tree = ast.parse(helper)
    helper_constants = literals(helper_tree)
    definitions = {n.name: n for n in helper_tree.body if isinstance(n, ast.FunctionDef)}
    extraction = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'frame_functions')
    extraction_constants = {}
    for node in extraction.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in ('names', 'constants'):
                extraction_constants[node.targets[0].id] = ast.literal_eval(node.value)
    names = extraction_constants['names']
    check(names == {'need', 'identity', 'fixed', 'canonical', 'write_new', 'verify_toolchain',
                   'pure_observer', 'source_signatures', 'canonical_object', 'compiler_call'}, 'extracted function set')
    check(names <= definitions.keys(), 'all original helper functions exist')
    copied = {name: hashlib.sha256(ast.dump(definitions[name], include_attributes=False).encode()).hexdigest()
              for name in sorted(names)}
    check(extraction_constants['constants'] == {'PROFILES', 'SCALAR_SHA', 'ELF_HEADER', 'SECTION',
        'SYMBOL', 'TYPE_IDS', 'EFFECT_BITS'}, 'extracted constant set')
    commands = [n for n in ast.walk(definitions['compiler_call']) if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
                and n.func.value.id == 'subprocess']
    check(len(commands) == 1 and commands[0].func.attr == 'Popen', 'original compiler process site')
    check(ast.unparse(commands[0].args[0]) == '[str(binary)]', 'only fixed binary is invoked')
    check('"PATH": ""' in ast.get_source_segment(helper.decode(), definitions['compiler_call']), 'empty PATH')
    direct_process_calls = [ast.unparse(n) for n in ast.walk(tree) if isinstance(n, ast.Call)
                           and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
                           and n.func.value.id == 'subprocess']
    check(not direct_process_calls, 'no new process path in adapter')

    catalog = json.loads(read(ROOT / 'brk-admission-source-work/source-delivery-manifest.json',
                             constants['SOURCE_DELIVERY_SHA']))
    check(len(catalog['files']) == 14 and catalog['source_model_calls'] == 0, 'authored source catalog')
    for row in catalog['files']:
        value = ident(read(Path(row['local_path']), row['sha256']))
        check(value == {key: row[key] for key in value}, 'full source catalog identity')
    review_path = ROOT / 'independent-brk-admission-review/review.json'
    review = json.loads(read(review_path, constants['REVIEW_SHA']))
    check(review['schema'] == 'heptakernel.brk-data-admission-independent-static-review.v1'
          and review['status'] == 'STATIC_SOURCE_REVIEW_PASS'
          and review['blocking_findings'] == [], 'independent frozen source review')
    check("source_review['status'] == 'STATIC_SOURCE_REVIEW_PASS'" in raw.decode()
          and "source_review['schema'] == 'heptakernel.brk-data-admission-independent-static-review.v1'" in raw.decode()
          and "source_review['blocking_findings'] == []" in raw.decode(),
          'adapter exact frozen source-review contract')
    source_rows = {}
    for profile, (source_name, sha, abi_name, abi_sha) in constants['FIXED'].items():
        source = read(ROOT / 'brk-admission-source-work/generated' / source_name, sha)
        abi = json.loads(read(ROOT / 'brk-admission-source-work/generated' / abi_name, abi_sha))
        text = source.decode()
        functions = re.findall(r'(?m)^fn (\w+)\(', text)
        imports_source = re.findall(r'(?m)^import (\w+)\(', text)
        calls = re.findall(r'\bcall\([^)]*\) \{"function":"(\w+)"\}', text)
        check(len(functions) == abi['source_counts']['functions'], 'function count')
        check(len(calls) == abi['source_counts']['calls'], 'call count')
        check(abi['source_sha256'] == sha and source.endswith(b'\n') and b'\r' not in source
              and all(text.splitlines()), 'canonical source bytes')
        if profile == 'ordinary':
            check(abi['metadata']['export'] == {'parameters': [6, 6], 'result': 3, 'effects': 10,
                  'call_sites': 0}, 'ordinary readonly full signature')
            check(not imports_source and abi['metadata']['expected_bytes'] == 352
                  and 'buffer.store' not in text, 'ordinary zero imports/stores')
            records, external = 1, 0
        else:
            meta = abi['metadata']
            check(len(meta['exports']) == 6 and len(meta['imports']) == 11 and meta['records'] == 17
                  and meta['expected_metadata_bytes'] == 5472 and meta['external_calls'] == 19,
                  'VM full metadata geometry')
            check(imports_source == meta['source_import_order']
                  and sum(calls.count(name) for name in imports_source) == 19, 'original VM import order/calls')
            check(meta['exports']['native_disk_init_brk_data_syscall'] == {'parameters': [6, 7],
                  'result': 1, 'effects': 30, 'call_sites': 0}, 'new VM export signature')
            records, external = 17, 19
        source_rows[profile] = {'source': ident(source), 'functions': len(functions), 'calls': len(calls),
                                'metadata_records': records, 'external_CALL_sites': external}

    prior = json.loads(read(ROOT / 'task-owner-original-compile-01/report.json',
                           constants['OWNER_ORIGINAL_REPORT_SHA']))
    views = ROOT / 'mm-policy-payload-compile-toolchain/link-views-compiler'
    expected = prior['compiler_inputs']
    check(len(expected) == 43, '43 views members')
    check({p.relative_to(views).as_posix() for p in views.rglob('*') if p.is_file()} == set(expected),
          'complete views member names')
    for name, row in expected.items():
        value = ident(read(views / name, row['sha256']))
        check(value == {key: row[key] for key in value}, 'views member identity')
    selection = json.loads(read(ROOT / 'restored-frame-toolchains-49924428696/selection.json',
                               constants['SELECTION_SHA']))
    vm = [p for p in selection['profiles'] if p['profile'] == 'vm']
    check(len(vm) == 1 and vm[0]['member_count'] == 555, '555 original VM members')
    chosen = vm[0]
    prefix = chosen['archive_prefix']
    vm_root = ROOT / 'restored-frame-toolchains-49924428696/retained' / prefix
    expected_vm = {row['path'][len(prefix):]: row for row in chosen['members']}
    check(len(expected_vm) == 555 and {p.relative_to(vm_root).as_posix() for p in vm_root.rglob('*') if p.is_file()}
          == set(expected_vm), 'complete VM member names')
    for name, row in expected_vm.items():
        value = ident(read(vm_root / name, row['sha256']))
        check(value['bytes'] == row['bytes'], 'VM member length')
    producers = {'ordinary': constants['VIEWS_SHA'], 'vm': helper_constants['PROFILES']['vm']['producer']}
    for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
        check(ident((views / name).read_bytes())['sha256'] == producers['ordinary'], 'views image')
        check(ident((vm_root / name).read_bytes())['sha256'] == producers['vm'], 'VM image')

    text = raw.decode()
    check("for command in report['commands']:" in text and "command[stream]" in text
          and "'saved original object changed'" in text and "'original object no longer equals a compiler output'" in text,
          'final command/original object binding')
    handler = next(n for n in ast.walk(tree) if isinstance(n, ast.ExceptHandler)
                   and any(isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute)
                           and x.func.attr == 'update' for x in ast.walk(n)))
    handler_text = ast.get_source_segment(text, handler)
    check(handler_text.index('.unlink(missing_ok=True)') < handler_text.index('inventory(output)'),
          'unverified PASS removed before secondary inventory')
    check(handler_text.count('.unlink(missing_ok=True)') == 2 and handler_text.count('try:') == 4,
          'protected cleanup/inventory/FAILED save/partial cleanup')
    for path, value in bound.items():
        check(ident(Path(path).read_bytes()) == value, 'final reviewer input reread')
    return {'schema': 'heptakernel.brk-data-compile-independent-static-review.v1', 'status': 'PASS',
            'reviewed_adapter': ident(raw), 'reviewed_frame_helper': ident(helper),
            'complete_extracted_function_AST_identities': copied, 'extracted_functions': len(copied),
            'extracted_constants': sorted(extraction_constants['constants']),
            'source_rows': source_rows, 'original_toolchain_members_read': {'ordinary': 43, 'vm': 555},
            'original_four_images_each_profile_bound': True, 'fixed_producers': producers,
            'source_catalog_files_read': 14, 'all_review_inputs_final_identity_reread': True,
            'read_input_count': len(bound), 'inputs': bound,
            'resolved_findings': [{'draft': '562481bd7e1035d7ce48c7043db7825b2013202f',
               'issue': 'unverified PASS could survive a final write/readback error or secondary inventory error',
               'resolution': 'remove prior receipt first; independently protect inventory and FAILED write; remove partial failure receipt'},
               {'issue': 'initial command stream/original object identities need final closure',
                'resolution': 'explicit final stdout/stderr identity equality and original.o equality to both complete stdout objects'},
               {'draft': '77b4210a70d7e93b33dc5bfdd218a5c987ab7061',
                'issue': 'pinned source review actually says STATIC_SOURCE_REVIEW_PASS, not PASS',
                'resolution': 'accept exact unchanged pinned review schema, STATIC_SOURCE_REVIEW_PASS and empty blocking_findings; no review bytes changed'}],
            'remaining_blocking_findings': [],
            'execution_scope_review': {'only_future_process_site': 'one unchanged pinned compiler_call per requested compile',
                'future_successful_pipeline_compiler_calls': 4, 'future_linker_calls': 0,
                'reviewer_adapter_imports_or_main_calls': 0, 'reviewer_compiler_calls': 0,
                'reviewer_linker_calls': 0, 'reviewer_prelink_entries': 0, 'reviewer_subject_entries': 0,
                'reviewer_provider_entries': 0, 'reviewer_library_loads': 0, 'reviewer_guest_executions': 0},
            'qualification': 'read-only Python AST, exact source bytes and complete static original-toolchain inventories; no compile result asserted',
            'object_semantics_or_runtime_activation_qualified': False}


if __name__ == '__main__':
    result = run()
    path = Path(__file__).resolve().parent / 'review.json'
    check(not path.exists(), 'fresh reviewer report')
    raw = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
    path.write_bytes(raw)
    check(path.read_bytes() == raw, 'review raw JSON readback')
    print(json.dumps({'status': result['status'], 'report': {'path': str(path), **ident(raw)},
                      'inputs_read': result['read_input_count'], 'reviewer_compiler_calls': 0}))
