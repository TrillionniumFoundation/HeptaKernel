#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and statically bind captured-frame owned getrusage without loading its terminal."""
from __future__ import annotations
import argparse
import ast
import json
from pathlib import Path
import shutil
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned frame qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]
import author_task_getrusage_owned_frame as author
import task_getrusage_owned_copyout_build_support as base

SOURCE, ABI, EXPORT = author.SOURCE, author.ABI, author.EXPORT
SCHEMA = 'heptakernel.task-getrusage-owned-frame-native.v1'
ORDINARY_ROLES, ORDINARY_SOURCES = base.ORDINARY_ROLES, base.ORDINARY_SOURCES
ORDINARY_EXPORTS = base.ORDINARY_EXPORTS
CALLER_IMPORTS = base.CALLER_IMPORTS
CALLER_EXPORTS = {EXPORT: ([7, 6, 7], 1, 30, 0)}
EXPORTS = (EXPORT, *ORDINARY_EXPORTS, author.owned.TERMINAL)
STACK_PROFILE = author.owned.STACK_PROFILE
sha, identity, write_json = base.sha, base.identity, base.write_json
elf, abi_records, user_contract = base.elf, base.abi_records, base.user_contract
compile_pair, verify_pair = base.compile_pair, base.verify_pair
inspect_ordinary = base.inspect_ordinary
input_manifest, check_inputs, artifacts = base.input_manifest, base.check_inputs, base.artifacts
linked_binding, link_complete, measure_stack = base.linked_binding, base.link_complete, base.measure_stack
qualifications, linking = base.qualifications, base.linking
terminal_double_source, planner_double_source = base.terminal_double_source, base.planner_double_source


def source_paths():
    seeds = set(base.source_paths())
    seeds |= {SOURCE, ABI, Path(author.__file__).resolve(), Path(__file__).resolve(),
        author.ADAPTER, ROOT/'src/task_getrusage_frame.hepta',
        ROOT/'compatibility/task-getrusage-frame-abi.json',
        ROOT/'docs/native-task-getrusage-owned-frame.md',
        ROOT/'tests/test_task_getrusage_owned_frame.py',
        ROOT/'tests/test_x86_vfs_syscall_frame.py'}
    pending, found = list(seeds), set()
    while pending:
        path = pending.pop()
        assert not path.is_symlink(), path
        path = path.resolve()
        assert path.is_file() and path.is_relative_to(ROOT), path
        if path in found:
            continue
        found.add(path)
        if path.suffix != '.py':
            continue
        names = []
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Import):
                names.extend(a.name.split('.')[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
                names.append(node.module.split('.')[0])
        for name in names:
            for folder in (ROOT, ROOT/'tools', ROOT/'tests'):
                candidate = folder/(name+'.py')
                if candidate.is_file():
                    pending.append(candidate)
    return sorted(found)


def source_binding():
    contract = json.loads(ABI.read_bytes())
    assert SOURCE.read_bytes() == author.source() and contract == author.contract()
    assert contract['root_bytes'] == [160, 65600, 5344]
    assert contract['root_alignments'] == [1, 4096, 8]
    assert contract['profile'] == user_contract.PROFILE
    assert contract['graph']['ordinary_gate_capacity'] == 24
    assert contract['stack'] == author.owned.stack_contract()
    raw = SOURCE.read_bytes()
    imports, original = author.owned_parts()
    assert raw.count(original) == 1 and raw.endswith(author.adapter_body())
    assert raw.split(b'\n', 2)[2].startswith(imports)
    assert raw.count(b'\nimport ') == 3
    assert not any(token in raw for token in (b'x86.', b'buffer.address', b'borrow.address'))
    assert raw.splitlines()[1] == ('exports('+EXPORT+')').encode()
    assert author.OWNED not in CALLER_IMPORTS and author.OWNED not in CALLER_EXPORTS
    return dict(source=identity(SOURCE), abi=identity(ABI), author=identity(Path(author.__file__)),
        contract=contract, retained_owned=base.source_binding(),
        original_adapter=identity(author.ADAPTER),
        owned_function_section_sha256=sha(original), adapter_body_sha256=sha(author.adapter_body()))


def scope():
    return dict(native_subject_calls=0, privileged_host_calls=0, guest_executions=0,
        default_runtime_qualified=False, actual_runtime_image_bound=False,
        actual_task_authority_authenticated=False, live_accounting_acquired=False,
        production_library_loaded=False, real_production_memory_copy=False,
        unified_mixed_profile_gate_claimed=False, full_linux_acceptance='HOLD',
        stack_profile=STACK_PROFILE, standalone_65536_status='HOLD',
        standalone_65536_qualified=False, component_graph_feasibility_only=True,
        integrated_caller_stack_proved=False)


def build(output, args):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output), **scope())
    try:
        result['binding'] = source_binding()
        paths = source_paths()
        result['source_inputs'] = input_manifest(paths)
        for path in paths:
            saved = output/'inputs'/path.relative_to(ROOT)
            saved.parent.mkdir(parents=True, exist_ok=True)
            saved.write_bytes(path.read_bytes())
        result['source_check'] = check_inputs(result['source_inputs'], output)
        result['compiler_qualifications'], result['compilers'] = qualifications(args)
        result['tools'] = {name: identity(shutil.which(name)) for name in ('ld','nm','objcopy','objdump')}
        result['tools']['python'] = identity(sys.executable)
        compilers = {name: Path(row['path']) for name, row in result['compilers'].items()}
        objects = {}
        for role in ORDINARY_ROLES:
            compiler = compilers['views' if role == 'ownership' else 'disjoint']
            row = compile_pair(output/'objects', compiler, role, ORDINARY_SOURCES[role].read_bytes())
            row['abi'] = inspect_ordinary(role, row['path'])
            objects[role] = row
        objects['caller'] = compile_pair(output/'objects', compilers['user_views'], 'caller', SOURCE.read_bytes())
        result['objects'] = objects
        caller = user_contract.inspect_object(Path(objects['caller']['path']).read_bytes(),
            imports=CALLER_IMPORTS, exports=CALLER_EXPORTS)
        assert len(caller['records']) == 4 and len(caller['relocations']) == 3
        result['caller_contract'] = caller
        ordinary = [Path(objects[role]['path']) for role in ORDINARY_ROLES]
        hashes = [objects[role]['object_sha256'] for role in ORDINARY_ROLES]
        admission = output/'ordinary-admission'
        admission.mkdir()
        graph = linking.admit_and_link(compilers['core'], admission, ordinary,
            exported=author.owned.PLANNER, expected_object_sha256=hashes)
        result['ordinary_graph'] = dict(object_paths=list(map(str, ordinary)),
            object_sha256=hashes, **graph)
        result['ordinary_text_binding'] = linked_binding(ordinary, graph['linked']['path'], ORDINARY_EXPORTS)
        records = [row for role in ORDINARY_ROLES for row in objects[role]['abi']]
        result['ordinary_import_binding'] = user_contract.bind_ordinary_providers(caller, records)
        assert {r['name'] for r in result['ordinary_import_binding']} == {
            author.owned.PROVIDER, author.owned.PLANNER}
        result['terminal'] = base.terminal.build(output/'terminal', args)
        terminal_path = Path(result['terminal']['object_paths'][0])
        all_paths = [Path(objects['caller']['path']), *ordinary, terminal_path]
        hashes = [sha(p.read_bytes()) for p in all_paths]
        result['production_object_paths'] = list(map(str, all_paths))
        library = link_complete(output/'production', all_paths, EXPORT, hashes)
        result['production_library'] = library
        result['production_text_binding'] = linked_binding(all_paths, library['path'], EXPORTS)
        result['caller_link_binding'] = user_contract.linked_binding(
            Path(objects['caller']['path']).read_bytes(), library['path'],
            imports=CALLER_IMPORTS, exports=CALLER_EXPORTS)
        result['production_stack'] = measure_stack(library['path'], EXPORTS)
        result.update(status='COMPILED', objects_total=6, completed_source_pairs=6,
            completed_source_compiles=12, ordinary_records=8, caller_records=4,
            retained_owned_function_section_byte_identical=True,
            original_adapter_private_rename_only=True, all_artifacts=artifacts(output))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output/'report.json', result)
    return result


def verify(result):
    assert result['schema'] == SCHEMA and result['status'] == 'COMPILED'
    assert result['binding'] == source_binding()
    assert set(result['source_inputs']) == {str(p.relative_to(ROOT)) for p in source_paths()}
    assert result['source_check'] == check_inputs(result['source_inputs'], result['output'])
    for name, row in result['tools'].items():
        assert identity(sys.executable if name == 'python' else shutil.which(name)) == row
    args = argparse.Namespace(core_compiler=Path(result['compilers']['core']['path']))
    for name in ('views','disjoint','user_views','kernel'):
        setattr(args, name+'_compiler_dir', Path(result['compilers'][name]['path']).parent)
    qualified, compilers = qualifications(args)
    assert qualified == result['compiler_qualifications'] and compilers == result['compilers']
    records = []
    for role in ORDINARY_ROLES:
        row = result['objects'][role]
        verify_pair(row, ORDINARY_SOURCES[role].read_bytes())
        assert row['compiler'] == compilers['views' if role == 'ownership' else 'disjoint']
        observed = inspect_ordinary(role, row['path'])
        assert row['abi'] == observed
        records.extend(observed)
    caller = result['objects']['caller']
    raw = verify_pair(caller, SOURCE.read_bytes())
    assert caller['compiler'] == compilers['user_views']
    observed = user_contract.inspect_object(raw, imports=CALLER_IMPORTS, exports=CALLER_EXPORTS)
    assert observed == result['caller_contract']
    assert user_contract.bind_ordinary_providers(observed, records) == result['ordinary_import_binding']
    base.verify_gate(result)
    base.terminal.verify(result['terminal'])
    assert result['terminal']['compiler'] == compilers['kernel']
    paths = [caller['path'], *[result['objects'][role]['path'] for role in ORDINARY_ROLES],
        result['terminal']['object_paths'][0]]
    assert result['production_object_paths'] == paths
    library = result['production_library']['path']
    assert identity(library) == result['production_library']
    assert linked_binding(paths, library, EXPORTS) == result['production_text_binding']
    assert user_contract.linked_binding(raw, library,
        imports=CALLER_IMPORTS, exports=CALLER_EXPORTS) == result['caller_link_binding']
    assert measure_stack(library, EXPORTS) == result['production_stack']
    assert (result['objects_total'], result['completed_source_pairs'], result['completed_source_compiles'],
        result['ordinary_records'], result['caller_records']) == (6,6,12,8,4)
    assert result['retained_owned_function_section_byte_identical'] is True
    assert result['original_adapter_private_rename_only'] is True
    assert result['all_artifacts'] == artifacts(result['output'])
    for key, expected in scope().items():
        assert result[key] == expected, key
    return result


def values_double_source():
    """An ordinary full64-status provider with explicit private diagnostic writes."""
    f = author.Function(author.owned.PROVIDER,
        (('which','u64'),('values','readbuf'),('projection','mutbuf')))
    checks = []
    for name, size in (('values',264),('projection',288)):
        length = f.op('buffer.len','usize',(name,))
        checks.append(f.op('compare.eq','bool',(length,f.const(size,'usize'))))
    f.branch(f.all(checks),'admitted',('projection',),'invalid')
    f.block('admitted',(('admitted_projection','mutbuf'),))
    view = author.borrow(f,'admitted_projection',272,16,False)
    count = f.read(view,0)
    status = f.read(view,8)
    author.end(f,view)
    f.write('admitted_projection',272,f.op('int.add.wrap','u64',(count,f.const(1))))
    f.ret(status)
    f.block('invalid')
    f.ret(f.const(author.INVALID))
    body = f.finish()
    helpers = author.owned.HELPERS
    for old, new in (('rr_read64','gofv_read64'),('rr_write64','gofv_write64')):
        body = body.replace(old,new)
        helpers = helpers.replace(old,new)
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+
        author.owned.PROVIDER+')\n'+body+helpers).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-only',type=Path)
    parser.add_argument('--output',type=Path)
    for name in ('core-compiler','views-compiler-dir','disjoint-compiler-dir','user-views-compiler-dir','kernel-compiler-dir'):
        parser.add_argument('--'+name,type=Path)
    args = parser.parse_args()
    if args.verify_only:
        result = verify(json.loads(args.verify_only.read_bytes()))
    else:
        assert args.output and all(getattr(args,n.replace('-','_')) for n in
            ('core-compiler','views-compiler-dir','disjoint-compiler-dir','user-views-compiler-dir','kernel-compiler-dir'))
        result = build(args.output,args)
    print(json.dumps(dict(status=result['status'],objects=result['objects_total'],
        production_library=result['production_library']['path'],
        maximum_required_stack_bytes=result['production_stack']['maximum_required_stack_bytes'],
        stack_profile=result['stack_profile'],standalone_65536_status='HOLD',
        native_subject_calls=0,privileged_host_calls=0,guest_executions=0),sort_keys=True))


if __name__ == '__main__':
    main()
