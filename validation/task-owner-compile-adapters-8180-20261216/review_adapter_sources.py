#!/usr/bin/env python3
"""Read-only AST/byte review. Never import, compile, or call a target checker."""
import ast
import builtins
import hashlib
import json
from pathlib import Path
import re
import symtable

ROOT = Path(__file__).resolve().parent
SEED = Path('/tmp/heptakernel-8180/shared-vm-seed-compile-work/tools/check_disk_init_shared_vm_seed_compile.py')
LIFETIME = Path('/tmp/heptakernel-8180/mm-policy-lifetime-compile-work/tools/check_task_mm_policy_lifetime_compile.py')


def ident(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def functions(text):
    return {node.name: node for node in ast.parse(text).body if isinstance(node, ast.FunctionDef)}


def frozen(text):
    node = next(node for node in ast.parse(text).body if isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == 'FROZEN' for t in node.targets))
    return json.loads(ast.literal_eval(node.value.args[0]))


def names_ok(text):
    table = symtable.symtable(text, '<unexecuted-source>', 'exec')
    declared = set(table.get_identifiers()) | set(dir(builtins))
    def walk(node):
        unresolved = []
        for child in node.get_children():
            unresolved.extend(name for name in child.get_identifiers()
                              if child.lookup(name).is_global()
                              and child.lookup(name).is_referenced() and name not in declared)
            unresolved.extend(walk(child))
        return unresolved
    result = sorted(set(walk(table)))
    assert not result, result
    return result


def ast_equal(a, b):
    return ast.dump(a, include_attributes=False) == ast.dump(b, include_attributes=False)


def main():
    seed_raw, lifetime_raw = SEED.read_bytes(), LIFETIME.read_bytes()
    assert ident(seed_raw)['git_blob'] == '049afb9dfc674a592e9add528c6baaae80519a18'
    assert ident(lifetime_raw)['git_blob'] == 'e1320072b51667dbbee48cbcbb632533986a2cfb'
    seed, lifetime = seed_raw.decode(), lifetime_raw.decode()
    seed_f, life_f = functions(seed), functions(lifetime)
    reviews = {}
    for kind, stem, source_pin, expected_count in (
        ('owner', 'disk_init_task_owner', '5594894c1e37ddae5c0b8bfe52c1730364e10817', 26),
        ('guard', 'disk_init_task_owner_guard', 'f2f90698ce13311347c4d02f1e67b9ffc486f8bf', 17)):
        name = 'tools/check_' + stem + '_compile.py'
        raw = (ROOT / name).read_bytes(); text = raw.decode(); tree = ast.parse(text)
        local = functions(text); pins = frozen(text)
        assert len(pins) + 1 == expected_count
        pinned = {name: ident((ROOT / name).read_bytes()) for name in pins}
        assert all(pinned[name]['git_blob'] == value for name, value in pins.items())
        assert pins['tools/hia_linux_views_compile.py'] == '42d654f749dea80cf8b0516838dc45495df65a36'
        assert pins['tools/hia_linux_scalar_compile.py'] == '038dbfc4f29edbac9016a25a4f3d798b3ed589d7'
        assert pins['compatibility/hia-link-views-toolchain-lock.json'] == '7e6827c207e0cb5755d9f49c5389c14a1163dc3e'
        assert ast_equal(local['qualified_compiler'], seed_f['qualified_compiler'])
        assert ast.get_source_segment(text, local['qualified_compiler']) == ast.get_source_segment(seed, seed_f['qualified_compiler'])
        names_ok(text)
        assert not any(isinstance(n, ast.Import) and any(a.name.startswith(('ctypes', 'mmap', 'subprocess')) for a in n.names)
                       for n in ast.walk(tree))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
        assert not any(isinstance(n.func, ast.Attribute) and n.func.attr in ('exec_module', 'CDLL', 'dlopen', 'mmap', 'system') for n in calls)
        command_calls = [n for n in calls if isinstance(n.func, ast.Name) and n.func.id == 'command']
        assert len(command_calls) == 2
        # Source order of AST walk is not a runtime claim; both fixed call sites are audited below.
        seen = [ast.unparse(n.args[2]) for n in command_calls]
        assert set(seen) == {"[compiler]", "[linker, '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack', '-e', '0', '-o', linked_path, object_path]"}
        assert ast.literal_eval(next(n for n in ast.walk(local['build']) if isinstance(n, ast.For)
                                     and isinstance(n.target, ast.Name) and n.target.id == 'index').iter) == (1, 2)
        src_name = 'src/' + stem + '.hepta'; source = (ROOT / src_name).read_bytes()
        assert ident(source)['git_blob'] == source_pin
        src = source.decode('ascii')
        assert src.endswith('\n') and '\r' not in src and all(line.strip() for line in src.splitlines())
        checked_source_counts = []
        for node in ast.walk(local['source_binding']):
            if not (isinstance(node, ast.Compare) and len(node.ops) == 1
                    and isinstance(node.ops[0], ast.Eq) and isinstance(node.comparators[0], ast.Constant)
                    and type(node.comparators[0].value) is int and isinstance(node.left, ast.Call)
                    and isinstance(node.left.func, ast.Name) and node.left.func.id == 'len'
                    and len(node.left.args) == 1 and isinstance(node.left.args[0], ast.Call)):
                continue
            inner = node.left.args[0]
            if not (isinstance(inner.func, ast.Attribute) and isinstance(inner.func.value, ast.Name)
                    and inner.func.value.id == 're' and inner.func.attr == 'findall'
                    and len(inner.args) == 2 and isinstance(inner.args[0], ast.Constant)
                    and isinstance(inner.args[1], ast.Name) and inner.args[1].id == 'text'):
                continue
            actual = len(re.findall(inner.args[0].value, src))
            assert actual == node.comparators[0].value, (name, inner.args[0].value, actual)
            checked_source_counts.append(dict(pattern=inner.args[0].value, actual=actual))
        bodies = {m[1]: m[0] for m in re.finditer(r'(?ms)^fn (\w+)\([^\n]*\n.*?^end\n', src)}
        local_calls = [json.loads(m[1])['function'] for m in re.finditer(r' = call\([^\n]*\) (\{[^\n]*\})$', src, re.M)]
        assert set(local_calls) <= set(bodies)
        abi_name = 'compatibility/' + stem.replace('_', '-') + '-abi.json'
        proof_name = 'compatibility/' + stem.replace('_', '-') + '-static-proof.json'
        abi, proof = (json.loads((ROOT / name).read_bytes()) for name in (abi_name, proof_name))
        if kind == 'owner':
            assert ast_equal(local['inspect_link'], life_f['inspect_link'])
            expected = [('native_disk_init_task_owner_preflight', ['readbuf'] * 3, 10),
                        ('native_disk_init_task_owner_publish', ['readbuf', 'readbuf', 'mutbuf'], 14),
                        ('native_disk_init_task_owner_retire', ['readbuf', 'readbuf', 'mutbuf'], 14)]
            assert len(bodies) == 13 and len(local_calls) == 81
            for entry, (export, params, effects) in zip(abi['exports'][:3], expected):
                assert entry['name'] == export and entry['parameters'] == params
                header = bodies[export].splitlines()[0]
                found = re.fullmatch(r'fn \w+\((.*?)\) -> \(u32\) effects\((.*?)\) entry\(start\)', header)
                assert [p.split(':')[1] for p in found[1].split(',')] == params
                assert sum({'read': 2, 'write': 4, 'trap': 8}[e] for e in found[2].split(',')) == effects
            assert abi['exports'][3]['name'] == 'native_disk_init_task_owner_start'
            assert 'native_disk_init_task_owner_start' not in bodies
            assert abi['source_inputs'] == proof['source_inputs'] and len(abi['source_inputs']) == 13
            for name, row in abi['source_inputs'].items(): assert row == pinned[name]
            assert abi['source_graph_counts'][src_name]['typed_instructions'] == 510
            assert abi['source_graph_counts'][src_name]['indented_statement_lines'] == 567
            assert abi['source_graph_counts'][src_name]['control_flow_edges'] == 49
            assert proof['abi_sha256'] == pinned[abi_name]['sha256']
            assert abi['scope'] == proof['scope']
            params = [[6, 6, 6], [6, 6, 7], [6, 6, 7]]
            masks, words, records, meta_bytes = [10, 14, 14], [6, 6, 6], 3, 992
        else:
            rewritten = ast.get_source_segment(text, local['inspect_link']).replace('single', 'three').replace('Single', 'Three').replace('len(original_abi) == 352', 'len(original_abi) == 992').replace('len(symbols) == 2', 'len(symbols) == 4')
            assert ast_equal(ast.parse(rewritten).body[0], life_f['inspect_link'])
            assert len(bodies) == 3 and len(local_calls) == 19 and 'buffer.store(' not in src
            assert abi['parameters'] == ['readbuf', 'u64', 'u64', 'u64']
            assert abi['effects'] == ['read', 'trap'] and abi['machine_argument_words'] == 5
            assert abi['source_identity'] == proof['source'] == ident(source)
            assert proof['abi'] == pinned[abi_name]
            assert len(abi['frozen_inputs']) == 5
            for name, row in abi['frozen_inputs'].items(): assert row == pinned[name]
            assert abi['source_graph'] == proof['source_graph'] == dict(functions=3, blocks=19, call_sites=19, external_call_sites=0, store_instructions=0, typed_instructions=149)
            params, masks, words, records, meta_bytes = [[6, 1, 1, 1]], [10], [5], 1, 352
        # The final identity read and cleanup must remain inside protected flow.
        main_node = local['main']; try_node = next(n for n in main_node.body if isinstance(n, ast.Try))
        assert any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == 'identity' for n in ast.walk(try_node))
        tail = main_node.body[main_node.body.index(try_node)+1:]
        assert not any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ('identity', 'file_bytes', 'inventory_tree') for node in tail for n in ast.walk(node))
        reviews[kind] = dict(path=name, identity=ident(raw), frozen_dependency_count=len(pins), source_input_count=expected_count,
            original_source=ident(source), original_compiler_validator_exact=True,
            linked_symbol_validator_exact_or_fixed_single_export_specialization=True,
            source_counts=dict(functions=len(bodies), local_call_sites=len(local_calls),
                named_typed_values=len(re.findall(r'(?m)^  \w+:\w+ = ', src)),
                unit_discards=len(re.findall(r'(?m)^  _ = ', src))),
            independently_evaluated_source_count_predicates=checked_source_counts,
            parameters=params, effect_masks=masks, machine_argument_words=words,
            metadata_records=records, complete_metadata_bytes=meta_bytes,
            original_source_not_split=True, separate_start_source_excluded=True,
            undefined_python_global_names=[], frozen_dependencies=pinned)
    result = dict(schema='heptakernel.task-owner-compile-adapters-static-self-review.v1', status='PASS',
        method='Only raw source/JSON/AST/symbol-table introspection; no checker imported or executed.',
        adapters=reviews, current_execution_counts=dict(checker_imports=0, checker_runs=0, native_compiler_invocations=0,
        static_linker_invocations=0, source_model_entries=0, subject_entries=0, library_loads=0, guests=0, refs_updated=0),
        qualification='SOURCE_AND_STATIC_TOOL_REVIEW_ONLY', future_process_limit='Exactly original compiler twice and static linker once per successful adapter run.')
    raw = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    path = ROOT / 'static-self-review.json'; path.write_bytes(raw); assert path.read_bytes() == raw
    print(json.dumps(dict(path=str(path), **ident(raw), status=result['status']), sort_keys=True))


if __name__ == '__main__':
    main()
