#!/usr/bin/env python3
"""Independent text/AST/byte review; never imports or runs the adapter."""
from pathlib import Path
import ast
import hashlib
import json
import re

ROOT = Path('/workspace/scratch/8180d1087e74/heptakernel-8180')
INPUTS = {}
RAW = {}


def check(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def read(path, sha=None):
    path = Path(path)
    check(path.is_file() and not path.is_symlink(), 'regular input ' + str(path))
    raw = path.read_bytes()
    got = identity(raw)
    if sha is not None:
        check(got['sha256'] == sha, 'fixed SHA ' + str(path))
    check(str(path) not in INPUTS or INPUTS[str(path)] == got, 'input changed on reread')
    INPUTS[str(path)], RAW[str(path)] = got, raw
    return raw


def definitions(raw):
    tree = ast.parse(raw)
    return tree, {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}


def literal_constants(tree, names):
    values = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in names:
                check(node.targets[0].id not in values, 'duplicate literal constant')
                values[node.targets[0].id] = ast.literal_eval(node.value)
    check(set(values) == set(names), 'complete fixed literal set')
    return values


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def independent_signatures(source, abi, profile):
    lines = source.decode('ascii').splitlines()
    check(source.endswith(b'\n') and b'\r' not in source and all(line.strip() for line in lines), 'canonical HIA')
    check(lines[0] == 'hia-asm.v1 hepta.hia.program.' + ('link-views' if profile == 'ordinary' else 'vmviews') + '.v1 selfhost_elf',
          'fixed HIA profile')
    check(abi['source_sha256'] == identity(source)['sha256'], 'authored HIA digest')
    export_names = lines[1][len('exports('):-1].split(',')
    check(lines[1].startswith('exports(') and lines[1].endswith(')') and export_names == abi['exports'], 'export declaration')
    functions, imports, call_names, blocks = {}, {}, [], 0
    type_ids = {'u64': 1, 'u32': 3, 'readbuf': 6, 'mutbuf': 7}
    effects = {'read': 2, 'write': 4, 'trap': 8, 'privilege': 16}
    for line in lines:
        match = re.fullmatch(r'fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\(\w+\)', line)
        if match:
            name, params, result, fx = match.groups()
            check(name not in functions, 'duplicate HIA function')
            functions[name] = ([p.split(':')[1] for p in params.split(',')] if params else [], result, fx.split(','))
        match = re.fullmatch(r'import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)', line)
        if match:
            name, params, result, fx = match.groups()
            check(name not in imports, 'duplicate HIA import')
            imports[name] = (params.split(',') if params else [], result, fx.split(','))
        match = re.fullmatch(r'  (?:\w+:\w+|_) = call\([^)]*\) \{"function":"(\w+)"\}', line)
        if match:
            call_names.append(match.group(1))
        blocks += line.startswith('block ')
    if profile == 'ordinary':
        check((len(functions), blocks, len(call_names), len(imports), len(export_names)) == (19, 112, 105, 0, 1), 'ordinary HIA counts')
        check(abi['metadata'] == {'arity': 3, 'bytes': 352, 'call_sites': 0, 'contract_word': 1,
              'effects': 10, 'kind': 2, 'magic': 'HIALVW01', 'parameter_types': [6, 6, 1],
              'records': 1, 'result_type': 3, 'stride': 320, 'version': 1}, 'original readonly metadata contract')
        check(functions[export_names[0]] == (['readbuf', 'readbuf', 'u64'], 'u32', ['read', 'trap']), 'ordinary public source signature')
        check(abi['root_bytes'] == [192, 40960] and abi['stores'] == abi['loans'] == 0, 'ordinary roots and zero effects')
        public = {export_names[0]: {'parameters': [6, 6, 1], 'result': 3, 'effects': 10, 'call_sites': 0, 'machine_words': 5}}
        return {'functions': 19, 'blocks': 112, 'calls': 105, 'imports': 0, 'exports': 1,
                'records': 1, 'metadata_bytes': 352, 'external_calls': 0, 'public': public}
    check((len(functions), blocks, len(call_names), len(imports), len(export_names)) == (92, 450, 759, 11, 7), 'VM HIA counts')
    meta = abi['metadata']
    check(meta['source_export_order'] == export_names and meta['source_import_order'] == list(imports), 'VM metadata declaration orders')
    check(meta['records'] == 18 and meta['expected_metadata_bytes'] == 5792 and meta['external_calls'] == 19,
          'VM complete metadata size')
    public = {}
    for kind, source_rows in [('exports', {n: functions[n] for n in export_names}), ('imports', imports)]:
        check(set(meta[kind]) == set(source_rows), 'VM exact public set')
        for name, (params, result, fx) in source_rows.items():
            check(len(fx) == len(set(fx)), 'duplicate source effect')
            types = [type_ids[p] for p in params]
            row = {'parameters': types, 'result': type_ids[result], 'effects': sum(effects[e] for e in fx),
                   'call_sites': call_names.count(name) if kind == 'imports' else 0}
            check(row == meta[kind][name], 'VM complete source signature ' + name)
            words = sum(2 if p in (6, 7) else 1 for p in types)
            check(words <= 6, 'public machine-word ceiling')
            public[name] = {**row, 'kind': kind, 'machine_words': words}
    check(sum(meta['imports'][name]['call_sites'] for name in imports) == 19, 'external call total')
    check(public['native_disk_init_brk_mlock_syscall'] == {'parameters': [6, 7, 1], 'result': 1,
          'effects': 30, 'call_sites': 0, 'kind': 'exports', 'machine_words': 5}, 'new VM full-u64 role')
    return {'functions': 92, 'blocks': 450, 'calls': 759, 'imports': 11, 'exports': 7,
            'records': 18, 'metadata_bytes': 5792, 'external_calls': 19, 'public': public}


def verify_views(root, original):
    expected = original['compiler_inputs']
    check(len(expected) == 43, 'views43 original inventory')
    paths = list(root.rglob('*'))
    check(not any(p.is_symlink() for p in paths), 'views tree symlink')
    check({p.relative_to(root).as_posix() for p in paths if p.is_file()} == set(expected), 'views full file set')
    found = {}
    for name, item in expected.items():
        raw = read(root / name, item['sha256'])
        found[name] = identity(raw)
        check(found[name] == {k: item[k] for k in found[name]}, 'views complete member identity')
    release = json.loads(RAW[str(root / 'report.json')])
    lock = json.loads(RAW[str(root / 'inputs/compatibility/hia-link-views-toolchain-lock.json')])
    sha = '58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4'
    check(release['status'] == 'PASS' and release['native_successor_rebuilds'] == 3
          and release['all_four_native_executables_byte_identical'] is True
          and release['source_and_producer_reread_unchanged'] is True
          and release['compiler_sha256'] == lock['compiler_sha256'] == sha
          and release['producer_sha256'] == lock['native_producer_sha256'], 'views release receipt')
    for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
        check(found[name]['sha256'] == sha and found[name]['bytes'] == 810457, 'views four original binaries')
    seed, successor = RAW[str(root / 'candidate/candidate-seed.hepta')], RAW[str(root / 'candidate/candidate-self.hepta')]
    check(identity(seed)['sha256'] == lock['seed_source_sha256'] == release['seed_source_sha256']
          and identity(successor)['sha256'] == lock['compiler_source_sha256'] == release['compiler_source_sha256'], 'views compiler source')
    left, right = seed.split(b'\n', 1), successor.split(b'\n', 1)
    check(left[1] == right[1] and left[0].decode() == lock['native_producer_input_header']
          and right[0].decode() == lock['self_rebuild_input_header'], 'views original source body/header')
    return {'files': len(found), 'producer': sha, 'binary_bytes': 810457,
            'all_members_read': True, 'release_and_headers_checked': True}


def verify_vm(root, selected, config):
    prefix = 'ext2-syscall-vm-views-compiler/'
    check(selected['archive_prefix'] == prefix and selected['member_count'] == len(selected['members']) == 555, 'VM selection count/prefix')
    expected = {}
    for row in selected['members']:
        check(row['path'].startswith(prefix), 'VM member prefix')
        name = row['path'][len(prefix):]
        check(name not in expected and name and not name.startswith('/') and '..' not in Path(name).parts and '\\' not in name,
              'VM member path')
        expected[name] = row
    paths = list(root.rglob('*'))
    check(not any(p.is_symlink() for p in paths), 'VM tree symlink')
    check({p.relative_to(root).as_posix() for p in paths if p.is_file()} == set(expected), 'VM complete file set')
    found = {}
    for name, row in expected.items():
        raw = read(root / name, row['sha256'])
        check(len(raw) == row['bytes'], 'VM member bytes')
        found[name] = identity(raw)
    release = json.loads(RAW[str(root / 'report.json')])
    lock = json.loads(RAW[str(root / 'candidate-lock.json')])
    qualification = json.loads(RAW[str(root / 'qualification/report.json')])
    sha = 'e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b'
    check(selected['compiler_sha256'] == config['producer'] == sha
          and release['status'] == 'PASS' and release['released'] is True
          and release['compiler_sha256'] == lock['compiler_sha256'] == sha, 'VM original release')
    check(release['qualification'] == qualification and qualification['status'] == 'PASS', 'VM entire qualification record')
    check(release['qualification_sha256'] == lock['qualification_sha256'] == identity(canonical(lock['qualification']))['sha256'], 'VM qualification digest')
    check(release['source_inputs_sha256'] == lock['source_inputs_sha256'] == identity(canonical(release['source_inputs']))['sha256'], 'VM source-input digest')
    check(len(release['source_inputs']) == 48 and len(release['artifacts']) == 553, 'VM source/artifact counts')
    for name, digest in release['source_inputs'].items():
        check(found['inputs/' + name]['sha256'] == digest, 'VM source-input identity')
    for name, row in release['artifacts'].items():
        check(row == {k: found[name][k] for k in ('bytes', 'sha256')}, 'VM released artifact identity')
    check(len(release['stages']) == 4, 'VM four original stages')
    for row in release['stages']:
        check(row['exit'] == 0 and row['bytes'] == 885855 and row['sha256'] == sha, 'VM original stage')
    for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
        check(found[name]['sha256'] == sha and found[name]['bytes'] == 885855, 'VM four original binaries')
    observer = RAW[str(root / 'inputs/tools/vm_views_contract.py')]
    scalar = RAW[str(root / 'inputs/tests/hia_link_scalar_support.py')]
    check(identity(observer)['sha256'] == config['observer_sha256']
          and identity(scalar)['sha256'] == 'a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7', 'VM exact pure readers')
    terminal = literal_constants(ast.parse(observer), ['TERMINALS'])['TERMINALS']
    check(set(terminal) == {'native_disk_init_anon_publish', 'native_disk_init_anon_zero'}, 'unchanged privilege roles')
    return {'files': len(found), 'producer': sha, 'binary_bytes': 885855,
            'source_inputs': 48, 'released_artifacts': 553,
            'all_members_read': True, 'original_qualification_checked': True,
            'pure_reader_identities': {'observer': identity(observer), 'scalar': identity(scalar)},
            'privilege_roles': sorted(terminal)}


def main():
    own = read(Path(__file__))
    raw = read(ROOT / 'brk-mlock-compile-work/tools/check_disk_init_brk_mlock_component_objects.py',
               '54acbd01193b350c6cf208abc1e13cdf89c04ee5e3f05cfd801fe07cc3a763ed')
    tree, funcs = definitions(raw)
    constants = literal_constants(tree, ['FRAME_ADAPTER_SHA', 'SOURCE_DELIVERY_SHAS', 'OWNER_ORIGINAL_REPORT_SHA',
                         'SELECTION_SHA', 'VIEWS_SHA', 'VIEWS_BYTES', 'REVIEW_SHAS', 'MODEL_SHA', 'FIXED'])
    baseline = read(ROOT / 'brk-admission-compile-work/tools/check_disk_init_brk_data_objects.py',
                    '85b89a193fe574f515cf28fc7df3a47af1a340f113913f543bc2926d32cdf7bd')
    _, older = definitions(baseline)
    unchanged = ('need', 'identity', 'read', 'save', 'json_bytes', 'frame_functions', 'views_inventory', 'inventory')
    body_bindings = {}
    for name in unchanged:
        a, b = ast.get_source_segment(raw.decode(), funcs[name]), ast.get_source_segment(baseline.decode(), older[name])
        check(a == b, 'complete unchanged adapter definition ' + name)
        body_bindings[name] = identity(a.encode())
    frame = read(ROOT / 'frame-object-compile-work/tools/check_disk_init_shared_frame_objects.py', constants['FRAME_ADAPTER_SHA'])
    frame_tree, frame_defs = definitions(frame)
    selected = ('need', 'identity', 'fixed', 'canonical', 'write_new', 'verify_toolchain', 'pure_observer', 'source_signatures', 'canonical_object', 'compiler_call')
    previous_review = json.loads(read(ROOT / 'brk-admission-compile-review/review.json'))
    frame_ast_ids = {}
    for name in selected:
        digest = hashlib.sha256(ast.dump(frame_defs[name], include_attributes=False).encode()).hexdigest()
        check(digest == previous_review['complete_extracted_function_AST_identities'][name], 'same original frame function AST ' + name)
        frame_ast_ids[name] = digest
    config = literal_constants(frame_tree, ['PROFILES'])['PROFILES']['vm']
    source_base = ROOT / 'brk-mlock-admission-source-work'
    catalog_counts, signatures = {}, {}
    for profile, filename, review_path in [
            ('ordinary', 'source-delivery-manifest.json', ROOT / 'independent-brk-mlock-source-review/review.json'),
            ('vm', 'composed-source-delivery-manifest.json', ROOT / 'brk-mlock-composed-independent-review/review.json')]:
        reviewed = json.loads(read(review_path, constants['REVIEW_SHAS'][profile]))
        check(reviewed['status'] == 'STATIC_SOURCE_REVIEW_PASS'
              and reviewed['findings' if profile == 'ordinary' else 'blocking_findings'] == [], 'source review closure')
        catalog = json.loads(read(source_base / filename, constants['SOURCE_DELIVERY_SHAS'][profile]))
        check(len(catalog['tree_entries']) == 12 and catalog['source_model_calls'] == catalog['compiler_calls'] == catalog['linker_calls'] == 0,
              'original author-only catalog')
        for row in catalog['tree_entries']:
            b = read(Path(row['local_path']), row['sha256'])
            check(len(b) == row['bytes'] and identity(b)['git_blob'] == row['sha'], 'complete source catalog bytes')
        catalog_counts[profile] = 12
        folder = source_base / ('generated' if profile == 'ordinary' else 'generated-composed')
        src_name, src_sha, abi_name, abi_sha = constants['FIXED'][profile]
        source, abi = read(folder / src_name, src_sha), json.loads(read(folder / abi_name, abi_sha))
        signatures[profile] = independent_signatures(source, abi, profile)
    model_path = source_base / 'model-01/report.json'
    model = json.loads(read(model_path, constants['MODEL_SHA']))
    check(model['status'] == 'PASS' and model['source_model_calls'] == model['completed_model_calls'] == 2474
          and model['VM_route_interpreted'] is False and model['source']['sha256'] == constants['FIXED']['ordinary'][1],
          'actual closed model receipt source scope')
    for item in model['fixed_inputs'].values():
        check(identity(read(Path(item['path']), item['identity']['sha256'])) == item['identity'], 'model fixed input')
    for name, ident in model['artifacts'].items():
        check(identity(read(model_path.parent / name, ident['sha256'])) == ident, 'model complete original artifact')
    prior = json.loads(read(ROOT / 'task-owner-original-compile-01/report.json', constants['OWNER_ORIGINAL_REPORT_SHA']))
    check(prior['status'] == 'PASS' and prior['native_compilations'] == 2, 'original views build custody')
    views = verify_views(ROOT / 'mm-policy-payload-compile-toolchain/link-views-compiler', prior)
    selection = json.loads(read(ROOT / 'restored-frame-toolchains-49924428696/selection.json', constants['SELECTION_SHA']))
    check(selection['source_commit'] == '255dbe3992576596bbbf57732f1fc01cb13714db'
          and selection['run_id'] == 49768412257 and selection['artifact_id'] == 17003328898, 'original selection lineage')
    selected_profiles = [p for p in selection['profiles'] if p['profile'] == 'vm']
    check(len(selected_profiles) == 1, 'one VM selection')
    vm = verify_vm(ROOT / 'restored-frame-toolchains-49924428696/retained' / selected_profiles[0]['archive_prefix'], selected_profiles[0], config)
    future_calls = [n for n in ast.walk(funcs['main']) if isinstance(n, ast.Call)
                    and isinstance(n.func, ast.Subscript) and isinstance(n.func.value, ast.Name)
                    and n.func.value.id == 'helper' and isinstance(n.func.slice, ast.Constant)
                    and n.func.slice.value == 'compiler_call']
    check(len(future_calls) == 2, 'exactly two unchanged compiler-call sites inside fixed two-profile loop')
    check(not any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                  and isinstance(n.func.value, ast.Name) and n.func.value.id == 'subprocess' for n in ast.walk(tree)),
          'adapter has no additional process launcher')
    for path, old in RAW.items():
        check(Path(path).read_bytes() == old, 'all review inputs final byte readback')
    review = {'schema': 'heptakernel.brk-mlock-compile-adapter-independent-review.v1',
              'status': 'STATIC_REVIEW_PASS', 'blocking_findings': [], 'adapter': identity(raw),
              'review_script': identity(own), 'baseline_adapter': identity(baseline),
              'eight_complete_function_bodies_unchanged': body_bindings,
              'ten_frame_function_ASTs_unchanged': frame_ast_ids,
              'independent_source_signatures': signatures, 'source_catalog_entries': catalog_counts,
              'closed_model_complete_artifacts_checked': len(model['artifacts']),
              'closed_model_fixed_inputs_checked': len(model['fixed_inputs']),
              'closed_model_report': identity(RAW[str(model_path)]),
              'toolchains': {'ordinary': views, 'vm': vm},
              'all_review_inputs_final_identity_reread': True,
              'input_count': len(INPUTS), 'inputs': INPUTS,
              'line_ranges': {n: [funcs[n].lineno, funcs[n].end_lineno] for n in funcs},
              'manual_control_flow_review': [
                  'Source bytes/ABIs and both independent reviews are fixed before any compiler call; both 12-entry author catalogs and all original closed-model artifacts are rehashed.',
                  'ordinary_observation_abi changes only observation field naming/shape, after exact original metadata equality; parameters6,6,1/result3/effects10/contract1 and five machine words remain.',
                  'VM descriptor only supplies the existing calls key; original source/ABI and seven exports/eighteen records/nineteen external calls remain bound.',
                  'Frame extraction uses ten unchanged definitions and seven constants from the exact read-once pinned Python bytes; neither adapter main nor a native harness is imported.',
                  'Only two compiler_call sites occur in the fixed ordinary/vm loop. The unchanged helper starts only a copied fixed original compiler with no arguments, empty PATH and LC_ALL=C, original stdin bytes and a120-second timeout.',
                  'Each successful profile requires two byte-identical entire outputs, zero stderr, canonical ELF layout, complete metadata, and saved object equality to both original stdout files.',
                  'VM uses the unchanged pure profile observer for every relocation/signature and unchanged two-terminal privilege contract. The ordinary zero-import object is fully covered by canonical metadata and zero relocation-section extent.',
                  'All source/toolchain/input identities and command streams are reread. PASS write/read is inside the outer try; any exception attempts removal of its unverified report then guarded FAILED output.',
                  'The failure path retains original available stdout/stderr and all output artifacts. A timeout/nonzero exit never qualifies as a successful compiler observation.',
                  'No linker, prelink, subject/provider, library, guest, runtime activation or source-model execution is requested by this adapter.'],
              'future_successful_pipeline_original_compiler_calls': 4,
              'reviewer_execution': {'adapter_imports': 0, 'adapter_function_calls': 0, 'author_calls': 0,
                                    'model_calls': 0, 'compiler_calls': 0, 'linker_calls': 0,
                                    'subject_entries': 0, 'provider_entries': 0, 'library_loads': 0, 'guest_runs': 0},
              'scope': 'Read-only source/AST and complete original file bytes. No object compilation result or runtime qualification claimed.'}
    out = Path(__file__).parent / 'review.json'
    raw_review = (json.dumps(review, indent=2, sort_keys=True) + '\n').encode()
    made = False
    try:
        with out.open('xb') as stream:
            made = True
            stream.write(raw_review)
        out.chmod(0o600)
        check(out.read_bytes() == raw_review, 'review output self-read')
    except BaseException:
        if made:
            out.unlink(missing_ok=True)
        raise
    print(json.dumps({'status': review['status'], 'review': identity(raw_review), 'input_count': len(INPUTS),
                      'toolchain_files': views['files'] + vm['files'], 'adapter_function_calls': 0, 'compiler_calls': 0}))


if __name__ == '__main__':
    main()
