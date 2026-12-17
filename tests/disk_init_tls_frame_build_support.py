#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the TLS frame graph and its separate HIA active-GS leaf."""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS SET graph qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_tls_frame as author
import bootstrap_hia_tlscall as producer
import check_hia_kernel_tls_stack as stack
import disk_init_tls_owner_build_support as owner
import hia_tls_prelink as prelink
import tlscall_contract as contract
import x86_tls_set_commit_build_support as terminal
import x86_tls_snapshot_build_support as snapshot
import disk_init_tls_active_gs_build_support as active_gs
import tls_released_compiler_support as released

sha, identity, elf = owner.sha, owner.identity, owner.elf
SOURCE, ABI = author.SOURCE, author.ABI
ORIGINAL = ROOT / 'src/disk_init_tls_set.hepta'
EXPORTS = author.EXPORTS
EXPORT_RECORDS = author.EXPORT_RECORDS
SCHEMA = 'heptakernel.disk-init-tls-frame-native.v1'
TLS_ROLES = ('coordinator', 'owner', 'planner', 'snapshot', 'set')
OBJECT_ROLES = (*TLS_ROLES, 'active_gs')


def source_paths():
    return sorted(set(owner.source_paths()) | set(snapshot.source_paths()) | set(terminal.source_paths()) |
                  set(producer.input_paths()) | set(stack.source_paths()) | set(active_gs.source_paths()) | set(released.source_paths()) |
                  {SOURCE, ABI, ORIGINAL, Path(__file__).resolve(), Path(author.__file__).resolve(),
                   Path(author.original.__file__).resolve(),
                   Path(prelink.__file__).resolve(), prelink.SOURCE, prelink.LOCK, producer.LOCK})


def source_binding():
    raw, spec = author.compose()
    assert SOURCE.read_bytes() == raw
    assert ABI.read_bytes() == (json.dumps(spec, indent=2, sort_keys=True) + '\n').encode()
    assert spec['root_bytes'] == 1024
    assert spec['graph'] == dict(objects=5, abi_records=22, external_relocations=9, native_gate_capacity=24)
    assert spec['raw_frame_bytes']==160 and spec['process_bytes']==32
    assert spec['token']['offset']==928 and spec['token']['remaining_tail']==[936,88]
    assert spec['original_set_source']['all_original_function_bodies_unchanged'] is True
    assert not any(token in raw for token in (b'x86.', b'buffer.address', b'borrow.address', b'mmio.'))
    return dict(source=identity(SOURCE), abi=identity(ABI), author=identity(Path(author.__file__)), contract=spec)


def compile_twice(output, compiler):
    output, compiler = Path(output), Path(compiler).resolve()
    raw = SOURCE.read_bytes()
    (output / 'coordinator.hepta').write_bytes(raw)
    runs = []
    for generation in range(2):
        run = subprocess.run([str(compiler)], input=raw, env={'PATH': ''}, capture_output=True, timeout=120)
        stdout = output / f'coordinator.compile-{generation}.stdout'
        stderr = output / f'coordinator.compile-{generation}.stderr'
        stdout.write_bytes(run.stdout)
        stderr.write_bytes(run.stderr)
        runs.append(dict(command=[str(compiler)], environment={'PATH': ''}, returncode=run.returncode,
                         stdout=identity(stdout), stderr=identity(stderr)))
        assert run.returncode == 0 and run.stdout.startswith(b'\x7fELF') and not run.stderr, runs[-1]
    assert runs[0]['stdout']['sha256'] == runs[1]['stdout']['sha256']
    path = output / 'coordinator.o'
    path.write_bytes((output / 'coordinator.compile-0.stdout').read_bytes())
    inspected = contract.inspect_object(path.read_bytes(), imports=author.IMPORTS, exports=EXPORT_RECORDS)
    return dict(object=identity(path), source=identity(SOURCE), compiler=identity(compiler), runs=runs, contract=inspected)


def measure_stack(linked, *, entry_points=EXPORTS):
    linked = Path(linked).resolve()
    before = identity(linked)
    parsed = elf(linked.read_bytes())
    section = parsed['sections']['.text']
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    decoder = Path(shutil.which('objdump') or '').resolve()
    assert decoder.is_file()
    decoder_identity = identity(decoder)
    instructions = stack.decode(section['data'], section['address'], decoder)
    policy = stack.load_policy()
    assert (policy['minimum_capacity_multiple'], policy['additional_reserve_bytes']) == (3, 4096)
    exports = {}
    for name in entry_points:
        analyzer = stack.Analyzer(instructions, [(section['address'], section['address'] + section['size'])],
                                  symbols, -1, 65536)
        bound = analyzer.function(symbols[name])
        assert bound['return_sites'] > 0 and not analyzer.handoff_sites
        required = (bound['bytes'] + 8) * 3 + 4096
        assert required <= 65536, (name, required)
        exports[name] = dict(export_stack_bytes=bound['bytes'], with_one_call_return_bytes=bound['bytes'] + 8,
                             required_stack_bytes=required, reachable_functions=len(analyzer.functions),
                             reachable_instructions=len(analyzer.decoded_reachable), critical_chain=bound['chain'])
    assert identity(linked) == before and identity(decoder) == decoder_identity
    return dict(exports=exports, required_stack_bytes=max(row['required_stack_bytes'] for row in exports.values()),
                fixed_stack_bytes=65536, minimum_capacity_multiple=3, additional_reserve_bytes=4096,
                linked=before, checker=identity(Path(stack.__file__)), decoder=decoder_identity,
                standalone_only=True, actual_runtime_stack_qualified=False)


def verify_provider_reports(paths):
    owned = json.loads(Path(paths['owner']).read_bytes())
    owner.verify(owned)
    sampled = snapshot.verify(paths['snapshot'])
    applied = terminal.verify(paths['set'])
    return owned, sampled, applied


def build(output, *, owner_native_report, snapshot_native_report, set_native_report,
          tlscall_compiler_dir, core_compiler, kernel_compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output),
                  privileged_host_calls=0, guest_executions=0, runtime_qualified=False, full_linux_acceptance='HOLD')
    try:
        binding = source_binding()
        providers = dict(owner=str(Path(owner_native_report).resolve()), snapshot=str(Path(snapshot_native_report).resolve()),
                         set=str(Path(set_native_report).resolve()))
        owned, sampled, applied = verify_provider_reports(providers)
        directory = Path(tlscall_compiler_dir).resolve()
        release = released.validate_tlscall(directory)
        qualification = release['qualification']
        compiler = Path(release['compiler']['path'])
        core = Path(core_compiler).resolve()
        assert sha(core.read_bytes()) == json.loads(producer.CORE_LOCK.read_bytes())['compiler_sha256']
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in inputs.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            target.write_bytes(raw)
        coordinator = compile_twice(output, compiler)
        leaf = active_gs.build(output / 'active-gs', kernel_compiler_dir=kernel_compiler_dir)
        objects = dict(coordinator=coordinator['object'],
                       owner=identity(owned['objects']['owner']['path']),
                       planner=identity(owned['objects']['planner']['path']),
                       snapshot=sampled['caller']['object'], set=applied['caller']['object'], active_gs=leaf['object'])
        paths = [Path(objects[role]['path']) for role in TLS_ROLES]
        digests = [objects[role]['sha256'] for role in TLS_ROLES]
        linked = prelink.link_graph(output / 'mixed-link', paths, digests, core, EXPORTS[1])
        assert (linked['graph']['objects'], linked['graph']['records'], linked['graph']['calls']) == (5, 22, 9)
        graph_path = output / 'mixed-link/graph.elf'
        result.update(status='COMPILED', source_binding=binding, source_inputs=inputs,
                      provider_reports={role: identity(path) for role, path in providers.items()},
                      compiler_qualification=qualification, released_compiler_validation=release,
                      tlscall_compiler_directory=str(directory), compiler=identity(compiler), core_compiler=identity(core),
                      coordinator=coordinator, active_gs=leaf, active_gs_report=identity(output/'active-gs/report.json'),
                      objects=objects, object_roles=list(OBJECT_ROLES),
                      mixed_graph_roles=list(TLS_ROLES), native_object_count=6,
                      active_gs_leaf_outside_mixed_gate=True, tlscall_import_allowlist_unchanged=True,
                      linked=linked, linked_image=identity(graph_path),
                      stack=measure_stack(graph_path))
        verify(result)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        owner.planner.write_json(output / 'report.json', result)
    return result


def verify(result):
    assert result['schema'] == SCHEMA and result['status'] == 'COMPILED'
    assert result['source_binding'] == source_binding()
    assert {str(path.relative_to(ROOT)) for path in source_paths()} == set(result['source_inputs'])
    for name, row in result['source_inputs'].items():
        assert identity(ROOT / name) == row
        assert sha((Path(result['output']) / 'inputs' / name).read_bytes()) == row['sha256']
    for row in result['provider_reports'].values():
        assert identity(row['path']) == row
    owned, sampled, applied = verify_provider_reports({role: row['path'] for role, row in result['provider_reports'].items()})
    assert result['objects']['owner'] == identity(owned['objects']['owner']['path'])
    assert result['objects']['planner'] == identity(owned['objects']['planner']['path'])
    assert result['objects']['snapshot'] == sampled['caller']['object']
    assert result['objects']['set'] == applied['caller']['object']
    assert identity(result['active_gs_report']['path'])==result['active_gs_report']
    assert json.loads(Path(result['active_gs_report']['path']).read_bytes())==result['active_gs']
    active_gs.verify(result['active_gs'])
    assert result['objects']['active_gs']==result['active_gs']['object']
    assert result['mixed_graph_roles']==list(TLS_ROLES) and result['native_object_count']==6
    assert result['active_gs_leaf_outside_mixed_gate'] and result['tlscall_import_allowlist_unchanged']
    assert identity(result['compiler']['path']) == result['compiler']
    assert identity(result['core_compiler']['path']) == result['core_compiler']
    assert result['released_compiler_validation']==released.validate_tlscall(result['tlscall_compiler_directory'])
    assert result['compiler_qualification']==result['released_compiler_validation']['qualification']
    assert result['compiler']==result['released_compiler_validation']['compiler']
    assert result['core_compiler']['sha256'] == json.loads(producer.CORE_LOCK.read_bytes())['compiler_sha256']
    caller = result['coordinator']
    assert caller['source'] == identity(SOURCE) and caller['compiler'] == result['compiler']
    assert caller['object'] == result['objects']['coordinator']
    assert identity(caller['object']['path']) == caller['object']
    raw = Path(caller['object']['path']).read_bytes()
    assert (Path(result['output']) / 'coordinator.hepta').read_bytes() == SOURCE.read_bytes()
    assert caller['contract'] == contract.inspect_object(raw, imports=author.IMPORTS, exports=EXPORT_RECORDS)
    assert len(caller['runs']) == 2
    for run in caller['runs']:
        assert run['command'] == [result['compiler']['path']] and run['environment'] == {'PATH': ''}
        assert run['returncode'] == 0
        for key in ('stdout', 'stderr'):
            assert identity(run[key]['path']) == run[key]
        assert Path(run['stdout']['path']).read_bytes() == raw
        assert Path(run['stderr']['path']).read_bytes() == b''
    raws = []
    assert result['object_roles'] == list(OBJECT_ROLES)
    assert set(result['objects']) == set(OBJECT_ROLES)
    for role in OBJECT_ROLES:
        row = result['objects'][role]
        assert identity(row['path']) == row
        if role in TLS_ROLES:
            raws.append(Path(row['path']).read_bytes())
    linked = result['linked']
    graph = linked['graph']
    directory = Path(result['output']) / 'mixed-link'
    assert json.loads((directory / 'report.json').read_bytes()) == linked
    assert prelink.inspect_order(raws, (directory / 'admission/gate-output.bin').read_bytes()) == graph
    assert prelink.bundle(raws) == (directory / 'admission/objects.bundle').read_bytes()
    assert identity(result['linked_image']['path']) == result['linked_image']
    ordered = [raws[index] for index in graph['order']]
    assert prelink.linked_binding(ordered, result['linked_image']['path']) == linked['binding']
    assert (graph['objects'], graph['records'], graph['calls']) == (5, 22, 9)
    assert linked['seal_mask'] == 15 and linked['host_subject_calls'] == 0
    assert result['stack'] == measure_stack(result['linked_image']['path'])
    assert result['privileged_host_calls'] == result['guest_executions'] == 0
    assert result['runtime_qualified'] is False and result['full_linux_acceptance'] == 'HOLD'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('owner-native-report', 'snapshot-native-report', 'set-native-report',
                 'tlscall-compiler-dir', 'core-compiler', 'kernel-compiler-dir', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    report = build(args.output, owner_native_report=args.owner_native_report,
                   snapshot_native_report=args.snapshot_native_report, set_native_report=args.set_native_report,
                   tlscall_compiler_dir=args.tlscall_compiler_dir, core_compiler=args.core_compiler,
                   kernel_compiler_dir=args.kernel_compiler_dir)
    verify(json.loads((args.output / 'report.json').read_bytes()))
    print(json.dumps(dict(status=report['status'], object=report['coordinator']['object'],
                          graph=report['linked']['graph'], required_stack_bytes=report['stack']['required_stack_bytes'])))


if __name__ == '__main__':
    main()
