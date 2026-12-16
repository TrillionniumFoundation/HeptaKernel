#!/usr/bin/env python3
"""Independent read-only source and receipt recalculation; no subject execution."""
from pathlib import Path
import ast
import hashlib
import json
import re

ROOT = Path('/workspace/scratch/8180d1087e74/heptakernel-8180/v2-usercopy-role-work')
OLD = Path('/tmp/heptakernel-8180/v2-frame-initializer-work')
EXPECTED = {
    'tools/author_disk_init_shared_frames.py': '4cb63ab31dfba5d847f301c60508afc89302a056',
    'generated/src/disk_init_shared_vm_frame.hepta': '975bce3a9f52088cfe7e2e9dbd2a0ec1503813f3',
    'generated/src/disk_init_shared_usercopy_frame.hepta': '12819922a710da924a48b6136957bd754a074a7d',
    'generated/compatibility/disk-init-shared-vm-frame-abi.json': '7616af57bb360954c3d83ebdf753fdbc236140f9',
    'generated/compatibility/disk-init-shared-usercopy-frame-abi.json': 'ac1ced41e47b7f9586980c7269c13237af792fd9',
    'generated/compatibility/disk-init-shared-frames-source-proof.json': '13f7cac0bb0b249df64dde2bf86740c96ca84396',
    'docs/disk-init-shared-frames.md': '72a5b35c104847d8f9fe9a783b8317fc9edb4784',
}
TYPE_IDS = {'u64': 1, 'usize': 2, 'u32': 3, 'readbuf': 6, 'mutbuf': 7}
EFFECTS = {'read': 2, 'write': 4, 'trap': 8, 'privilege': 16}
WRAPPER = b'''fn native_disk_init_usercopy_frame(raw:mutbuf,user:mutbuf,context:mutbuf) -> (u32) effects(privilege,read,write,trap) entry(start)
block start(raw:mutbuf,user:mutbuf,context:mutbuf)
  status:u32 = call(raw,user,context) {"function":"native_disk_init_shared_usercopy_frame"}
  ret(status)
end
'''
CALL = b'''bridge_arguments_site:
    movq captured_frame(%rip),%rdi
    movl $160,%esi
    movl $COPY_BASE,%edx
    movl $4096,%ecx
    leaq system_context(%rip),%r8
    movl $122880,%r9d
bridge_call_site:
    call native_disk_init_usercopy_frame
bridge_call_return:
    cmpl $16,%eax
    je process_exit
    testl %eax,%eax
    jne fatal_status
'''


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def bodies(raw):
    result = {}
    for m in re.finditer(rb'^fn (\w+)\([^\n]*\n(?:(?!^end\n)[\s\S])*?^end\n', raw, re.M):
        name = m.group(1).decode()
        need(name not in result, 'duplicate function')
        result[name] = m.group(0)
    need(len(result) == len(re.findall(rb'^fn ', raw, re.M)), 'function coverage')
    return result


def declarations(raw):
    text = raw.decode('ascii')
    lines = text.splitlines()
    need(raw.endswith(b'\n') and b'\r' not in raw and all(x.strip() for x in lines), 'canonical text')
    exports = re.fullmatch(r'exports\(([^)]*)\)', lines[1]).group(1).split(',')
    imports, functions, import_order = {}, {}, []
    for line in lines:
        m = re.fullmatch(r'import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)', line)
        if m:
            name, args, result, effects = m.groups()
            need(name not in imports, 'duplicate import')
            imports[name] = (args.split(',') if args else [], result, effects.split(','))
            import_order.append(name)
        m = re.fullmatch(r'fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\(\w+\)', line)
        if m:
            name, args, result, effects = m.groups()
            need(name not in functions, 'duplicate function signature')
            functions[name] = ([x.split(':')[1] for x in args.split(',')] if args else [], result, effects.split(','))
    calls = re.findall(r'\bcall\([^)]*\) \{"function":"(\w+)"\}', text)
    expected = {'source_export_order': exports, 'source_import_order': import_order, 'exports': {}, 'imports': {}}
    for kind, names, decls in [('imports', import_order, imports), ('exports', exports, functions)]:
        for name in names:
            params, result, effects = decls[name]
            need(len(effects) == len(set(effects)), 'duplicate effect')
            expected[kind][name] = {'parameters': [TYPE_IDS[x] for x in params], 'result': TYPE_IDS[result],
                                   'effects': sum(EFFECTS[x] for x in effects), 'call_sites': calls.count(name) if kind == 'imports' else 0}
            need(sum(2 if x in ('readbuf', 'mutbuf') else 1 for x in params) <= 6, 'foreign ABI width')
    expected['records'] = len(imports) + len(exports)
    expected['expected_metadata_bytes'] = 32 + 320 * expected['records']
    expected['external_calls'] = sum(x['call_sites'] for x in expected['imports'].values())
    return expected, {'functions': len(functions), 'imports': len(imports), 'calls': len(calls),
                      'blocks': len(re.findall(r'^block ', text, re.M)),
                      'value_instructions': len(re.findall(r'^  [^\n]+ = ', text, re.M)),
                      'terminators': len(re.findall(r'^  (?:branch |jump |ret\(|unreachable)', text, re.M))}


def literal(tree, name):
    found = [n.value for n in tree.body if isinstance(n, ast.Assign) and len(n.targets) == 1
             and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name]
    need(len(found) == 1, 'literal assignment ' + name)
    return ast.literal_eval(found[0])


def main():
    retained = {}
    ids = {}
    for rel, digest in EXPECTED.items():
        p = ROOT / rel
        need(p.is_file() and not p.is_symlink(), 'regular input')
        b = p.read_bytes()
        need(identity(b)['git_blob'] == digest, 'frozen file differs ' + rel)
        retained[p] = b
        ids[rel] = identity(b)
    author = retained[ROOT / 'tools/author_disk_init_shared_frames.py']
    new_ast = ast.parse(author)
    old_author = (OLD / 'tools/author_disk_init_shared_frames.py').read_bytes()
    need(identity(old_author)['git_blob'] == '12b5cb546c648269a72c8520c1ddfdbbde8becea', 'prior author')
    old_ast = ast.parse(old_author)
    need(literal(new_ast, 'PINS') == literal(old_ast, 'PINS'), 'all original 28 pins unchanged')
    need(literal(new_ast, 'USERCOPY_ROLE_WRAPPER').encode() == WRAPPER, 'wrapper literal')
    need(literal(new_ast, 'INITIALIZER_WRAPPER') == literal(old_ast, 'INITIALIZER_WRAPPER'), 'initializer literal unchanged')
    old_f = {n.name: n for n in old_ast.body if isinstance(n, ast.FunctionDef)}
    new_f = {n.name: n for n in new_ast.body if isinstance(n, ast.FunctionDef)}
    unchanged = [n for n in old_f if ast.dump(old_f[n], include_attributes=False) == ast.dump(new_f[n], include_attributes=False)]
    changed = [n for n in old_f if n not in unchanged]
    need(changed == ['generate', 'main'], 'only reviewed author functions changed')
    need(set(new_f) - set(old_f) == {'original_usercopy_call_binding'}, 'new binding helper only')
    pins = literal(new_ast, 'PINS')
    input_ids = {}
    for rel, digest in pins.items():
        p = OLD / 'inputs' / rel
        b = p.read_bytes()
        need(identity(b)['git_blob'] == digest, 'original dependency ' + rel)
        retained[p] = b
        input_ids[rel] = identity(b)
    vm = retained[ROOT / 'generated/src/disk_init_shared_vm_frame.hepta']
    old_vm = (OLD / 'generated/src/disk_init_shared_vm_frame.hepta').read_bytes()
    need(vm == old_vm and identity(vm)['git_blob'] == '975bce3a9f52088cfe7e2e9dbd2a0ec1503813f3', 'entire VM unchanged')
    uc = retained[ROOT / 'generated/src/disk_init_shared_usercopy_frame.hepta']
    old_uc = (OLD / 'generated/src/disk_init_shared_usercopy_frame.hepta').read_bytes()
    need(identity(old_uc)['git_blob'] == 'bae4a9d44c89b20ffa9851e30ee228e59d11bce2', 'prior UC')
    old_header = b'exports(native_disk_init_shared_usercopy_frame)\n'
    new_header = b'exports(native_disk_init_shared_usercopy_frame,native_disk_init_usercopy_frame)\n'
    need(uc.endswith(WRAPPER) and uc.count(new_header) == old_uc.count(old_header) == 1, 'unique wrapper/export')
    inverse = uc[:-len(WRAPPER)].replace(new_header, old_header)
    need(inverse == old_uc and len(uc) - len(old_uc) == 324, 'complete inverse 324-byte delta')
    before, after = bodies(old_uc), bodies(uc)
    need(len(before) == 28 and len(after) == 29, '28 old + 1 new functions')
    need(all(after[name] == body for name, body in before.items()), 'all original bodies unchanged')
    need(after['native_disk_init_usercopy_frame'] == WRAPPER, 'exact new body')
    vm_abi = json.loads(retained[ROOT / 'generated/compatibility/disk-init-shared-vm-frame-abi.json'])
    uc_abi = json.loads(retained[ROOT / 'generated/compatibility/disk-init-shared-usercopy-frame-abi.json'])
    proof = json.loads(retained[ROOT / 'generated/compatibility/disk-init-shared-frames-source-proof.json'])
    old_proof = json.loads((OLD / 'generated/compatibility/disk-init-shared-frames-source-proof.json').read_bytes())
    for key in ['dependencies', 'unchanged_VM_helpers', 'unchanged_coordinator_functions', 'VM_inventory', 'VM_metadata_expectation', 'original_profile_binding']:
        if key in old_proof:
            need(proof[key] == old_proof[key], 'prior proof unchanged ' + key)
    need(proof['dependencies'] == input_ids, 'complete dependency inventory')
    for label, raw, abi in [('VM', vm, vm_abi), ('usercopy', uc, uc_abi)]:
        expected, counts = declarations(raw)
        for key, value in expected.items():
            need(abi['metadata'][key] == value == proof[label + '_metadata_expectation'][key], 'metadata ' + label + '/' + key)
        for key, value in counts.items():
            need(abi['source_counts'][key] == value == proof[label + '_inventory']['counts'][key], 'count ' + label + '/' + key)
        need(abi['source_sha256'] == identity(raw)['sha256'], 'ABI binds complete source')
    need((uc_abi['metadata']['records'], uc_abi['metadata']['expected_metadata_bytes'], uc_abi['metadata']['external_calls']) == (21, 6752, 35), '21 records, 35 foreign sites')
    need(uc_abi['root_bytes'] == [160, 4096, 122880], 'unchanged root sizes')
    signature = {'parameters': [7, 7, 7], 'result': 3, 'effects': 30, 'call_sites': 0}
    need(list(uc_abi['metadata']['source_export_order']) == ['native_disk_init_shared_usercopy_frame', 'native_disk_init_usercopy_frame'], 'two export order')
    need(all(v == signature for v in uc_abi['metadata']['exports'].values()), 'identical mutbuf/u32/effect ABI')
    for key in ['CFG', 'call_graph']:
        before_map = old_proof['usercopy_inventory'][key]
        need(all(proof['usercopy_inventory'][key][n] == v for n, v in before_map.items()), 'retained graph ' + key)
    need(proof['usercopy_inventory']['call_graph']['native_disk_init_usercopy_frame'] == ['native_disk_init_shared_usercopy_frame'], 'one local call')
    assembly = retained[OLD / 'inputs/arch/x86_64/disk_init_boot.S']
    need(assembly.count(CALL) == 1 and len(re.findall(rb'^\s+call native_disk_init_usercopy_frame$', assembly, re.M)) == 1, 'original unique caller and guards')
    need(b'    movq 112(%rax),%rdx\n' in assembly, 'full saved-result read')
    binding = uc_abi['stable_usercopy_role']
    need(binding == proof['stable_usercopy_role_and_original_caller_compatibility'], 'same call binding')
    need(binding['original_call_and_guard_source'] == identity(CALL), 'full exact argument/control span')
    need(binding['signature'] == signature and binding['root_bytes'] == [160, 4096, 122880], 'source/caller shape')
    need(binding['argument_registers'] == ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9'], 'six machine words')
    need(binding['runtime_activation'] is False and binding['source_name_agreement_alone_qualifies_runtime'] is False, 'unqualified execution boundary')
    receipts = {}
    for rel in ['generated/author-receipt.json', 'check-root/author-receipt.json', 'author.stdout', 'author.stderr', 'check.stdout', 'check.stderr']:
        p = ROOT / rel
        b = p.read_bytes()
        retained[p] = b
        receipts[rel] = identity(b)
    author_receipt = json.loads(retained[ROOT / 'generated/author-receipt.json'])
    author_stdout = json.loads(retained[ROOT / 'author.stdout'])
    check_stdout = json.loads(retained[ROOT / 'check.stdout'])
    need(author_receipt == author_stdout, 'saved author receipt equals actual stdout data')
    need(retained[ROOT / 'check-root/author-receipt.json'] == retained[ROOT / 'generated/author-receipt.json'], 'check-root retained author receipt is an exact copy')
    need(author_receipt['mode'] == 'author' and check_stdout['mode'] == 'check', 'actual two receipt modes')
    check_copy = dict(check_stdout);check_copy['mode'] = 'author'
    need(check_copy == author_receipt, 'check stdout differs only in mode')
    need(retained[ROOT / 'author.stderr'] == retained[ROOT / 'check.stderr'] == b'', 'both stderr files empty')
    need(author_receipt['status'] == 'PASS' and author_receipt['author'] == identity(author), 'frozen author PASS receipt')
    need(author_receipt['inputs'] == input_ids, 'all original input identities')
    for rel, entry in author_receipt['outputs'].items():
        b = retained[ROOT / ('generated/' + rel)]
        need(identity(b) == entry, 'complete authored output identity')
        need((ROOT / 'check-root' / rel).read_bytes() == b, 'check-root full output copy')
    need(author_receipt['native_compiler_invocations'] == author_receipt['subject_entries'] == 0 and author_receipt['runtime_activation'] is False, 'source-only receipts')
    for p, b in retained.items():
        need(p.read_bytes() == b, 'final source/readback identity')
    result = {'schema': 'heptakernel.usercopy-stable-role-independent-recalculation.v1', 'status': 'PASS',
              'sources': ids, 'original_input_count': len(input_ids), 'original_inputs': input_ids,
              'whole_prior_VM_source_unchanged': identity(vm),
              'recovered_complete_prior_UC': identity(inverse), 'old_function_count': 28,
              'all_old_function_bodies_unchanged': {n: identity(b) for n, b in before.items()},
              'new_wrapper': identity(WRAPPER), 'whole_source_delta_bytes': 324,
              'source_counts': {'VM': vm_abi['source_counts'], 'usercopy': uc_abi['source_counts']},
              'metadata': {'VM': vm_abi['metadata'], 'usercopy': uc_abi['metadata']},
              'author_AST_unchanged_functions': unchanged, 'author_AST_changed_functions': changed,
              'author_AST_new_function': 'original_usercopy_call_binding',
              'original_call_binding': binding, 'receipts': receipts,
              'check_root_author_receipt_is_retained_author_mode_copy': True,
              'actual_check_receipt_is_check_stdout': True,
              'all_read_files_reread_unchanged': True,
              'zero_execution_scope': {'author_imports_or_calls': 0, 'HIA_source_entries': 0, 'compiler_calls': 0,
                                       'linker_calls': 0, 'native_entries': 0, 'native_library_loads': 0,
                                       'prelink_entries': 0, 'provider_entries': 0, 'guest_executions': 0},
              'runtime_activation': False}
    raw = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    output = Path('/tmp/heptakernel-8180/usercopy-role-delta-static-recalculation.json')
    with output.open('xb') as stream:
        stream.write(raw)
    need(output.read_bytes() == raw, 'review result readback')
    print(json.dumps({'path': str(output), **identity(raw), 'status': result['status']}, sort_keys=True))


if __name__ == '__main__':
    main()
