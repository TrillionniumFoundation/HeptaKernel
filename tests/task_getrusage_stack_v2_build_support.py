#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build both sequential getrusage graphs and measure the unchanged 64-KiB policy."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Stack-v2 qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'),str(ROOT/'tools')]
import author_task_getrusage_stack_v2 as author
import task_getrusage_owned_copyout_build_support as base
import task_getrusage_owned_frame_build_support as old_frame

sha, identity, write_json = base.sha, base.identity, base.write_json
SCHEMA = 'heptakernel.task-getrusage-stack-v2-native.v1'
CAPACITY = 65536
CALLER_EXPORTS = dict(copyout=base.CALLER_EXPORTS,frame=old_frame.CALLER_EXPORTS)
EXPORTS = dict(copyout=base.EXPORTS,frame=old_frame.EXPORTS)


def source_paths():
    return sorted(set(old_frame.source_paths()) | set(author.SOURCES.values()) |
                  {author.ABI,Path(author.__file__).resolve(),Path(__file__).resolve(),
                   ROOT/'tests/test_task_getrusage_stack_v2.py'})


def source_binding():
    result = dict(original_copyout=base.source_binding(),original_frame=old_frame.source_binding())
    generated = author.generated()
    assert json.loads(author.ABI.read_bytes()) == author.contract()
    for role,data in generated.items():
        assert author.SOURCES[role].read_bytes() == data
    result.update(contract=author.contract(),sources={r:identity(p) for r,p in author.SOURCES.items()})
    assert generated['frame'].endswith(author.frame.adapter_body())
    assert generated['frame'].count(generated['copyout'].split(b'\n',5)[5]) == 1
    return result


def measure_stack(library, exports):
    before = identity(library)
    parsed = base.elf(Path(library).read_bytes())
    text = parsed['sections']['.text']
    symbols = {name:row['value'] for name,row in parsed['symbols'].items()}
    decoder = Path(shutil.which('objdump')).resolve()
    decoder_identity = identity(decoder)
    policy = base.stack.load_policy()
    assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes']) == (3,4096)
    instructions = base.stack.decode(text['data'],text['address'],decoder)
    rows = {}
    for name in exports:
        check = base.stack.Analyzer(instructions,[(text['address'],text['address']+text['size'])],
                                   symbols,-1,CAPACITY)
        bound = check.function(symbols[name])
        assert bound['return_sites'] > 0 and not check.handoff_sites
        required = 3*(bound['bytes']+8)+4096
        assert 0 < required <= CAPACITY, (name,required,CAPACITY)
        rows[name] = dict(export_stack_bytes=bound['bytes'],required_stack_bytes=required,
                          critical_chain=bound['chain'],reachable_functions=len(check.functions),
                          explicit_trap_sites=sorted(check.trap_sites),
                          possible_divide_exception_sites=sorted(check.arithmetic_trap_sites))
    assert identity(library) == before and identity(decoder) == decoder_identity
    return dict(exports=rows,maximum_required_stack_bytes=max(r['required_stack_bytes'] for r in rows.values()),
                capacity_bytes=CAPACITY,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
                formula='3 * (reachable_stack_bytes + 8) + 4096',
                all_export_graphs_fit=True,decoder=decoder_identity,
                checker=identity(Path(base.stack.__file__)),policy=identity(base.stack.POLICY),
                integrated_caller_stack_proved=False,actual_runtime_image_bound=False)


def build_graph(output, role, objects, terminal):
    exported = author.owned.EXPORT if role == 'copyout' else author.frame.EXPORT
    caller = Path(objects[role]['path'])
    paths = [caller,*[Path(objects[r]['path']) for r in base.ORDINARY_ROLES],
             Path(terminal['object_paths'][0])]
    library = base.link_complete(Path(output)/role,paths,exported,[sha(p.read_bytes()) for p in paths])
    return dict(export=exported,object_paths=list(map(str,paths)),objects_total=6,
                library=library,full_text_binding=base.linked_binding(paths,library['path'],EXPORTS[role]),
                caller_binding=base.user_contract.linked_binding(caller.read_bytes(),library['path'],
                    imports=base.CALLER_IMPORTS,exports=CALLER_EXPORTS[role]),
                stack=measure_stack(library['path'],EXPORTS[role]),
                original_terminal_linked=True,production_library_loaded=False,
                native_subject_calls=0,privileged_calls=0,guest_executions=0)


def verify_graph(row, role, report):
    objects = report['objects']
    exported = author.owned.EXPORT if role == 'copyout' else author.frame.EXPORT
    paths = [objects[role]['path'],*[objects[r]['path'] for r in base.ORDINARY_ROLES],
             report['terminal']['object_paths'][0]]
    assert row['object_paths'] == paths and row['export'] == exported and row['objects_total'] == 6
    assert identity(row['library']['path']) == row['library']
    assert base.linked_binding(paths,row['library']['path'],EXPORTS[role]) == row['full_text_binding']
    assert base.user_contract.linked_binding(Path(paths[0]).read_bytes(),row['library']['path'],
        imports=base.CALLER_IMPORTS,exports=CALLER_EXPORTS[role]) == row['caller_binding']
    assert measure_stack(row['library']['path'],EXPORTS[role]) == row['stack']
    assert row['original_terminal_linked'] and not row['production_library_loaded']
    assert row['native_subject_calls'] == row['privileged_calls'] == row['guest_executions'] == 0


def build(output,args):
    output = Path(output).resolve(); output.mkdir(parents=True,exist_ok=False)
    result = dict(schema=SCHEMA,status='STARTED',output=str(output),native_subject_calls=0,
                  privileged_host_calls=0,guest_executions=0,default_runtime_qualified=False,
                  live_accounting_acquired=False,full_linux_acceptance='HOLD')
    try:
        result['binding'] = source_binding()
        result['source_inputs'] = base.input_manifest(source_paths())
        for name in result['source_inputs']:
            target = output/'inputs'/name; target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes((ROOT/name).read_bytes())
        result['source_check'] = base.check_inputs(result['source_inputs'],output)
        result['compiler_qualifications'],result['compilers'] = base.qualifications(args)
        objects = {}
        for role in base.ORDINARY_ROLES:
            source = author.SOURCES['planner'] if role == 'planner' else base.ORDINARY_SOURCES[role]
            compiler = Path(result['compilers']['views' if role == 'ownership' else 'disjoint']['path'])
            objects[role] = base.compile_pair(output/'objects',compiler,role,source.read_bytes())
            objects[role]['abi'] = base.inspect_ordinary(role,objects[role]['path'])
        for role in ('copyout','frame'):
            objects[role] = base.compile_pair(output/'objects',Path(result['compilers']['user_views']['path']),
                                             role,author.SOURCES[role].read_bytes())
            objects[role]['caller_contract'] = base.user_contract.inspect_object(
                Path(objects[role]['path']).read_bytes(),imports=base.CALLER_IMPORTS,exports=CALLER_EXPORTS[role])
        result['objects'] = objects
        ordinary = [Path(objects[r]['path']) for r in base.ORDINARY_ROLES]
        hashes = [sha(p.read_bytes()) for p in ordinary]
        admission = output/'ordinary-admission'; admission.mkdir()
        graph = base.linking.admit_and_link(Path(result['compilers']['core']['path']),admission,ordinary,
                                          exported=author.owned.PLANNER,expected_object_sha256=hashes)
        result['ordinary_graph'] = dict(object_paths=list(map(str,ordinary)),object_sha256=hashes,**graph)
        result['ordinary_text_binding'] = base.linked_binding(ordinary,graph['linked']['path'],base.ORDINARY_EXPORTS)
        records = [row for role in base.ORDINARY_ROLES for row in objects[role]['abi']]
        result['caller_ordinary_bindings'] = {
            role:base.user_contract.bind_ordinary_providers(objects[role]['caller_contract'],records)
            for role in ('copyout','frame')}
        result['terminal'] = base.terminal.build(output/'terminal',args)
        result['graphs'] = {role:build_graph(output/'production',role,objects,result['terminal'])
                            for role in ('copyout','frame')}
        result.update(status='COMPILED',unique_objects_total=7,completed_source_compiles=14,
                      all_artifacts=base.artifacts(output))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error)); raise
    finally:
        write_json(output/'report.json',result)
    return result


def verify(result):
    assert result['schema'] == SCHEMA and result['status'] == 'COMPILED'
    assert result['binding'] == source_binding()
    assert set(result['source_inputs']) == {str(p.relative_to(ROOT)) for p in source_paths()}
    assert result['source_check'] == base.check_inputs(result['source_inputs'],result['output'])
    args = argparse.Namespace(core_compiler=Path(result['compilers']['core']['path']))
    for name in ('views','disjoint','user_views','kernel'):
        setattr(args,name+'_compiler_dir',Path(result['compilers'][name]['path']).parent)
    qualified,compilers = base.qualifications(args)
    assert qualified == result['compiler_qualifications'] and compilers == result['compilers']
    records = []
    for role in base.ORDINARY_ROLES:
        row = result['objects'][role]
        source = author.SOURCES['planner'] if role == 'planner' else base.ORDINARY_SOURCES[role]
        base.verify_pair(row,source.read_bytes())
        assert row['compiler'] == compilers['views' if role == 'ownership' else 'disjoint']
        assert row['abi'] == base.inspect_ordinary(role,row['path'])
        records.extend(row['abi'])
    for role in ('copyout','frame'):
        row = result['objects'][role]
        raw = base.verify_pair(row,author.SOURCES[role].read_bytes())
        assert row['compiler'] == compilers['user_views']
        assert row['caller_contract'] == base.user_contract.inspect_object(raw,
            imports=base.CALLER_IMPORTS,exports=CALLER_EXPORTS[role])
        assert result['caller_ordinary_bindings'][role] == base.user_contract.bind_ordinary_providers(
            row['caller_contract'],records)
    base.verify_gate(result)
    base.terminal.verify(result['terminal'])
    assert set(result['graphs']) == {'copyout','frame'}
    for role,row in result['graphs'].items(): verify_graph(row,role,result)
    assert result['unique_objects_total'] == 7 and result['completed_source_compiles'] == 14
    assert base.artifacts(result['output']) == result['all_artifacts']
    assert result['native_subject_calls'] == result['privileged_host_calls'] == result['guest_executions'] == 0
    assert not result['default_runtime_qualified'] and not result['live_accounting_acquired']
    assert result['full_linux_acceptance'] == 'HOLD'
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--verify-only',type=Path); p.add_argument('--output',type=Path)
    for name in ('core-compiler','views-compiler-dir','disjoint-compiler-dir','user-views-compiler-dir','kernel-compiler-dir'):
        p.add_argument('--'+name,type=Path)
    args = p.parse_args()
    report = verify(json.loads(args.verify_only.read_bytes())) if args.verify_only else build(args.output,args)
    print(json.dumps(dict(status=report['status'],stack_bytes={r:g['stack']['maximum_required_stack_bytes']
        for r,g in report['graphs'].items()},capacity_bytes=CAPACITY,native_subject_calls=0,
        privileged_host_calls=0,guest_executions=0),sort_keys=True))


if __name__ == '__main__': main()
