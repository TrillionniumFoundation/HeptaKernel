#!/usr/bin/env python3
"""Independent read-only byte, declaration and route review; no project imports."""
from pathlib import Path
import ast
import collections
import hashlib
import json
import re

ROOT = Path('/tmp/heptakernel-8180/v2-frame-composed-work')

def ident(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def literal(raw, name):
    tree = ast.parse(raw)
    matches = [n.value for n in tree.body if isinstance(n, ast.Assign)
               and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
               and n.targets[0].id == name]
    assert len(matches) == 1, name
    return ast.literal_eval(matches[0])

def funcs(raw):
    source = raw.decode('ascii')
    assert source.endswith('\n') and '\r' not in source
    assert all(line.strip() for line in source.splitlines())
    matches = list(re.finditer(r'^fn (\w+)\([^\n]*\n.*?^end\n', source, re.M | re.S))
    result = {m[1]: m[0] for m in matches}
    assert len(result) == len(matches)
    header = source[:matches[0].start()]
    assert header + ''.join(result.values()) == source
    return header, result

def signature(line, function):
    rx = (r'fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\(\w+\)' if function
          else r'import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)')
    m = re.fullmatch(rx, line)
    assert m, line
    types = [part.split(':')[-1] for part in m[2].split(',')] if m[2] else []
    effects = m[4].split(',') if m[4] else []
    assert len(effects) == len(set(effects))
    mask = sum({'read': 2, 'write': 4, 'trap': 8, 'privilege': 16}[e] for e in effects)
    return m[1], (types, m[3], mask)

def inventory(raw):
    header, bodies = funcs(raw)
    imports = dict(signature(line, False) for line in header.splitlines() if line.startswith('import '))
    function_signatures = dict(signature(body.splitlines()[0], True) for body in bodies.values())
    assert not set(imports) & set(bodies)
    assert len(imports) == sum(x.startswith('import ') for x in header.splitlines())
    exports = re.findall(r'^exports\(([^)]*)\)$', header, re.M)
    assert len(exports) == 1
    exports = exports[0].split(',')
    assert len(exports) == len(set(exports)) and set(exports) <= set(bodies)
    all_signatures = imports | function_signatures
    call_counts = collections.Counter()
    graph = {}
    counts = {'functions': len(bodies), 'imports': len(imports), 'blocks': 0,
              'value_instructions': 0, 'terminators': 0, 'calls': 0, 'typed_CFG_edges': 0}
    for name, body in bodies.items():
        targets = re.findall(r' = call\([^\n]*\) \{"function":"(\w+)"\}', body)
        assert all(t in all_signatures for t in targets)
        assert all((all_signatures[t][2] & ~function_signatures[name][2]) == 0 for t in targets)
        graph[name] = targets
        call_counts.update(targets)
        counts['calls'] += len(targets)
        blocks = list(re.finditer(r'^block (\w+)\(([^)]*)\)\n(.*?)(?=^block |^end\n)', body, re.M | re.S))
        blocktypes = {m[1]: [p.split(':')[1] for p in m[2].split(',')] if m[2] else [] for m in blocks}
        assert len(blocks) == len(blocktypes)
        counts['blocks'] += len(blocks)
        for block in blocks:
            names = dict(p.split(':') for p in block[2].split(',')) if block[2] else {}
            lines = block[3].splitlines()
            assert lines
            for line in lines[:-1]:
                m = re.fullmatch(r'  (?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?', line)
                assert m, line
                n, t, discard, op, argtext, attr = m.groups()
                args = argtext.split(',') if argtext else []
                assert all(a in names for a in args), line
                if op == 'call':
                    target = json.loads(attr)['function']
                    expected, result, effect = all_signatures[target]
                    assert [names[a] for a in args] == expected and t == result, line
                if discard is None:
                    assert n not in names, line
                    names[n] = t
                counts['value_instructions'] += 1
            term = lines[-1]
            counts['terminators'] += 1
            if term.startswith('  branch '):
                m = re.fullmatch(r'  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)', term)
                assert m and names[m[1]] == 'bool'
                edges = [(m[2], m[3]), (m[4], m[5])]
            elif term.startswith('  jump '):
                m = re.fullmatch(r'  jump (\w+)\(([^)]*)\)', term)
                assert m
                edges = [(m[1], m[2])]
            else:
                m = re.fullmatch(r'  ret\((\w+)\)', term)
                assert m and names[m[1]] == function_signatures[name][1]
                edges = []
            for label, argtext in edges:
                args = argtext.split(',') if argtext else []
                assert [names[a] for a in args] == blocktypes[label]
                counts['typed_CFG_edges'] += 1
    ids = {'u64': 1, 'usize': 2, 'u32': 3, 'readbuf': 6, 'mutbuf': 7}
    def record(name, sig, imported):
        types, result, effects = sig
        assert sum(2 if t in ('readbuf', 'mutbuf') else 1 for t in types) <= 6
        return {'parameters': [ids[t] for t in types], 'result': ids[result],
                'effects': effects, 'call_sites': call_counts[name] if imported else 0}
    metadata = {'imports': {n: record(n, s, True) for n, s in imports.items()},
                'exports': {n: record(n, function_signatures[n], False) for n in exports}}
    metadata['external_calls'] = sum(call_counts[n] for n in imports)
    metadata['records'] = len(imports) + len(exports)
    metadata['source_import_order'] = list(imports)
    metadata['source_export_order'] = exports
    return counts, metadata, graph

def main():
    author = (ROOT / 'tools/author_disk_init_shared_frames.py').read_bytes()
    assert ident(author)['git_blob'] == '939fb48513cf76c883daa4fa11018a259737ec0d'
    pins = literal(author, 'PINS')
    assert len(pins) == 18
    inputs = {n: (ROOT / 'inputs' / n).read_bytes() for n in pins}
    assert all(ident(inputs[n])['git_blob'] == pin for n, pin in pins.items())
    vm_raw = (ROOT / 'generated/src/disk_init_shared_vm_frame.hepta').read_bytes()
    uc_raw = (ROOT / 'generated/src/disk_init_shared_usercopy_frame.hepta').read_bytes()
    assert ident(vm_raw)['git_blob'] == '203fcd1f32bc790982aa93789e1be76cd9e20812'
    assert ident(uc_raw)['git_blob'] == 'bae4a9d44c89b20ffa9851e30ee228e59d11bce2'
    vm_header, vm = funcs(vm_raw)
    old_header, old_vm = funcs(inputs['src/disk_init_vm_frame.hepta'])
    coord_header, coord = funcs(inputs['src/disk_init_shared_vm_coordinator.hepta'])
    assert len(coord) == 64 and all(vm[n] == body for n, body in coord.items())
    helpers = ['vf_adapter', 'vf_read_req', 'vf_read_frame', 'vf_write_word', 'vf_adapter_apply']
    assert all(vm[n] == old_vm[n] for n in helpers)
    assert list(vm) == list(coord) + helpers[:-1] + ['native_disk_init_vm_frame', helpers[-1]]
    bridge = 'import native_vfs_frame_bridge(mutbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)\n'
    old_exports = 'exports(native_disk_init_shared_anon_init,native_disk_init_shared_anon_syscall,native_disk_init_brk_syscall)\n'
    new_exports = old_exports[:-2] + ',native_disk_init_vm_frame)\n'
    assert vm_header.count(bridge) == 1 and vm_header.count(new_exports) == 1
    assert vm_header.replace(bridge, '').replace(new_exports, old_exports) == coord_header
    restored_coord = vm_header.replace(bridge, '').replace(new_exports, old_exports) + ''.join(vm[n] for n in coord)
    assert restored_coord.encode() == inputs['src/disk_init_shared_vm_coordinator.hepta']
    frame = vm['native_disk_init_vm_frame']
    original_frame = old_vm['native_disk_init_vm_frame']
    addition = ('  shared_brk_number:u64 = const() {"value":12}\n'
                '  shared_is_brk:bool = compare.eq(route_v15,shared_brk_number)\n'
                '  shared_is_vm:bool = bool.or(route_v23,shared_is_brk)\n'
                '  branch shared_is_vm process(nraw,ncontext) ordinary(nraw,nuser,ncontext)\n')
    old_select = '  branch route_v23 process(nraw,ncontext) ordinary(nraw,nuser,ncontext)\n'
    execute = re.search(r'^block execute\(.*?(?=^block prepare_result\()', original_frame, re.M | re.S)[0]
    new_region = re.search(r'^block execute\(.*?(?=^block prepare_result\()', frame, re.M | re.S)[0]
    dispatcher = ('block execute(shared_draw:mutbuf,shared_dcontext:mutbuf)\n'
                  '  shared_number_at:usize = const() {"value":392}\n'
                  '  shared_number:u64 = call(shared_dcontext,shared_number_at) {"function":"vf_read_frame"}\n'
                  '  shared_brk_request:u64 = const() {"value":12}\n'
                  '  shared_brk_selected:bool = compare.eq(shared_number,shared_brk_request)\n'
                  '  branch shared_brk_selected execute_brk(shared_draw,shared_dcontext) execute_anon(shared_draw,shared_dcontext)\n')
    anon = execute.replace('block execute(', 'block execute_anon(').replace('native_disk_init_anon_syscall', 'native_disk_init_shared_anon_syscall')
    brk = execute.replace('block execute(', 'block execute_brk(').replace('native_disk_init_anon_syscall', 'native_disk_init_brk_syscall')
    brk = re.sub(r'\broute_v(\d+)\b', r'shared_brk_v\1', brk)
    brk = re.sub(r'\beraw\b', 'shared_braw', brk)
    brk = re.sub(r'\becontext\b', 'shared_bcontext', brk)
    assert new_region == dispatcher + anon + brk
    assert frame.count(addition) == 1 and frame.count(new_region) == 1
    assert frame.replace(addition, old_select).replace(new_region, execute) == original_frame
    uc = uc_raw.decode()
    old_uc = inputs['src/disk_init_usercopy_frame.hepta'].decode()
    inverse = uc
    for new, old, count in [('native_disk_init_shared_usercopy_frame', 'native_disk_init_usercopy_frame', 2),
                            ('native_disk_init_shared_usercopy_plan', 'native_disk_init_usercopy_plan', 6)]:
        assert len(re.findall(r'\b' + new + r'\b', inverse)) == count
        inverse = re.sub(r'\b' + new + r'\b', old, inverse)
    new_bound = '  route_v956:u64 = const() {"value":1074036736}\n'
    old_bound = '  route_v956:u64 = const() {"value":1073774592}\n'
    assert inverse.count(new_bound) == 1
    inverse = inverse.replace(new_bound, old_bound)
    assert inverse == old_uc
    assert len(re.findall(r'\bnative_disk_init_vm_frame\b', uc)) == 2
    assert uc.count('{"function":"native_disk_init_usercopy"}') == 5
    proof = json.loads((ROOT / 'generated/compatibility/disk-init-shared-frames-source-proof.json').read_bytes())
    assert proof['dependencies'] == {n: ident(b) for n, b in inputs.items()}
    assert proof['unchanged_coordinator_functions'] == {n: ident(b.encode()) for n, b in coord.items()}
    assert proof['unchanged_VM_helpers'] == {n: ident(vm[n].encode()) for n in helpers}
    observed = {}
    for kind, raw, profile in [('VM', vm_raw, 'vm'), ('usercopy', uc_raw, 'user')]:
        counts, meta, graph = inventory(raw)
        assert counts == proof[kind + '_inventory']['counts']
        assert graph == proof[kind + '_inventory']['call_graph']
        expected = proof[kind + '_metadata_expectation']
        assert all(expected[k] == v for k, v in meta.items())
        abi_kind = 'vm' if kind == 'VM' else 'usercopy'
        abi = json.loads((ROOT / f'generated/compatibility/disk-init-shared-{abi_kind}-frame-abi.json').read_bytes())
        assert abi['source_sha256'] == ident(raw)['sha256']
        assert abi['metadata'] == expected and abi['source_counts'] == counts
        assert expected['expected_metadata_bytes'] == 32 + 320 * meta['records']
        table = literal(inputs[f'tools/{"vm_views_contract" if kind == "VM" else "userviews_contract"}.py'], 'TERMINALS')
        overlay = literal(inputs[f'tools/hia_{profile}_views_overlay.py'], 'PRIVILEGED_IMPORTS')
        results = {n: 1 for n in overlay} if kind == 'VM' else literal(inputs['tools/hia_user_views_overlay.py'], 'PRIVILEGED_RESULTS')
        assert table == {n: (list(ts), results[n], 30) for n, ts in overlay.items()}
        for n, row in meta['imports'].items():
            if row['effects'] & 16:
                assert (row['parameters'], row['result'], row['effects']) == table[n]
            if n in table:
                assert (row['parameters'], row['result'], row['effects']) == table[n]
        lock = json.loads(inputs[f'compatibility/hia-{profile}-views-toolchain-lock.json'])
        assert lock['privileged_imports'] == {n: {'parameters': t, 'result': r, 'effects': e, 'scalar_words': 6} for n, (t, r, e) in table.items()}
        observed[kind] = {'counts': counts, 'metadata': meta, 'original_profile_declarations_match': True}
    for n, raw in inputs.items():
        assert (ROOT / 'inputs' / n).read_bytes() == raw
    assert (ROOT / 'generated/src/disk_init_shared_vm_frame.hepta').read_bytes() == vm_raw
    assert (ROOT / 'generated/src/disk_init_shared_usercopy_frame.hepta').read_bytes() == uc_raw
    print(json.dumps({'status': 'PASS', 'scope': 'Read-only text and AST comparison, no project imports or HIA execution',
                      'inputs': {n: ident(b) for n, b in inputs.items()},
                      'VM': ident(vm_raw), 'usercopy': ident(uc_raw), 'observed': observed,
                      'whole_coordinator_inverse': True, 'unchanged_coordinator_bodies': 64,
                      'unchanged_vf_helpers': 5, 'whole_original_route_inverse': True,
                      'whole_original_usercopy_inverse': True, 'author_imports': 0,
                      'HIA_entries': 0, 'compiler_invocations': 0, 'linker_invocations': 0,
                      'native_libraries': 0, 'guest_entries': 0}, indent=2, sort_keys=True))

if __name__ == '__main__':
    main()
