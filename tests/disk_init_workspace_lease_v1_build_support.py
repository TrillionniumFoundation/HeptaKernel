#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the additive BSP workspace lease with the original native compiler.

The subject is inspected only. Privileged execution belongs to the separately
bound guest, and the original activation source and compiler lock are immutable.
"""
from __future__ import annotations
import argparse, ast, json, re, shutil, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Workspace lease qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_workspace_lease_v1 as author
import bootstrap_hia_kernel as kernel
import check_disk_init_boot_stack as stack
import disk_init_syscall_start_build_support as common
import test_guest_workspace_activation as activation
from hia_link_scalar_support import elf
sha, identity, write_json = common.sha, common.identity, common.write_json
SOURCE, ABI = ROOT / author.SOURCE, ROOT / author.ABI
ORIGINAL = ROOT / author.ORIGINAL
EXPORT = author.EXPORT
SCHEMA = 'heptakernel.disk-init-workspace-lease-native.v1'
TOOLS = ('objcopy', 'objdump', 'nm', 'ld')


def source_paths():
    pending, seen = [Path(__file__).resolve()], set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT)
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Import):
                names = [item.name for item in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            else:
                continue
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for base in (ROOT, ROOT / 'tests', ROOT / 'tools'):
                    candidate = base / suffix
                    if candidate.is_file():
                        pending.append(candidate)
    return sorted(seen | {SOURCE, ABI, ORIGINAL, kernel.LOCK, stack.POLICY})


def binding():
    assert SOURCE.read_bytes() == author.source()
    contract = json.loads(ABI.read_bytes())
    assert contract == author.contract()
    assert contract['retained_activation']['complete_original_functions'] == 16
    assert contract['root_bound_bootstrap_lease'] is True
    assert contract['transferable_task_lease'] is False
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=contract,
                exact_forward_and_inverse_source_derivation=True)


def stack_bound(row):
    parsed = elf(Path(row['path']).read_bytes())
    text = parsed['sections']['.text']
    decoded = stack.decode(text['data'], 0, Path(shutil.which('objdump')))
    modeled, atomic_sites = dict(decoded), []
    for address, ins in decoded.items():
        if ins.operation == 'lock':
            modeled[address] = activation.atomic_projection(ins)
            atomic_sites.append(dict(address=address, bytes=ins.raw.hex(), operands=ins.operands))
    assert len(atomic_sites) == 2
    symbols = {name: item['value'] for name, item in parsed['symbols'].items()}
    analyzer = stack.Analyzer(modeled, [(0, text['size'])], symbols, -1, 65536)
    bound = analyzer.function(symbols[EXPORT])
    assert bound['return_sites'] and not analyzer.handoff_sites
    bodies = list(re.finditer(rb'^fn ([A-Za-z_0-9]+)\([^\n]*\n[\s\S]*?^end\n',
                             SOURCE.read_bytes(), re.M))
    names = [body[1].decode() for body in bodies]
    assert len(names) == len(set(names)) == 30 and names[0] == 'f0'
    starts = sorted(address for address, mode in analyzer.functions if mode == 'native')
    assert len(starts) == len(bodies) + 1 == len(analyzer.functions) == 31
    assert starts[0] == 0 and starts[-1] == symbols[EXPORT]
    by_address = dict(zip(starts, names + ['export:' + EXPORT], strict=True))
    functions = []
    for body, address in zip(bodies, starts[:-1], strict=True):
        result = analyzer.function(address)
        calls = sorted(result['calls'], key=lambda item: item['address'])
        actual = [by_address[item['target']] for item in calls]
        expected = [name.decode() for name in re.findall(rb'"function":"([A-Za-z_0-9]+)"', body[0])]
        assert actual == expected, (by_address[address], actual, expected)
        functions.append(dict(name=by_address[address], address=address,
            maximum_stack_bytes=result['bytes'], source_body_sha256=sha(body[0]), calls=calls))
    assert [by_address[item['target']] for item in bound['calls']] == ['f0']
    for site in atomic_sites:
        owners = [by_address[start] for start, end in zip(starts, starts[1:])
                  if start <= site['address'] < end]
        assert len(owners) == 1
        site['function'] = owners[0]
    assert {site['function'] for site in atomic_sites} == {'wl_wa_install', 'wl_wa_rollback'}
    required = 3 * (bound['bytes'] + 8) + 4096
    assert required <= 65536
    return dict(status='PASS', maximum_stack_bytes=bound['bytes'],
        required_reservation_bytes=required, capacity=65536,
        policy='3 * (reachable stack bytes + 8) + 4096',
        reachable_functions=31, complete_function_call_order=functions,
        exactly_modeled_atomic_sites=atomic_sites, compiler_trap_sites=sorted(analyzer.trap_sites),
        unchanged_analyzer=identity(stack.__file__),
        exact_projection_definition=identity(activation.__file__),
        production_code_executed=False, full_image_four_stacks_qualified=False)


def artifacts(output):
    output = Path(output)
    return {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path != output / 'report.json'}


def verify(report):
    if not isinstance(report, dict):
        report = json.loads(Path(report).read_bytes())
    assert report['schema'] == SCHEMA and report['status'] == 'COMPILED'
    assert report['binding'] == binding()
    output = Path(report['output']).resolve()
    assert report['output'] == str(output)
    assert report['compiler'] == identity(report['compiler']['path'])
    assert report['compiler_qualification'] == kernel.validate_compiler(Path(report['compiler']['path']).parent)
    assert report['tools'] == {name: identity(shutil.which(name)) for name in TOOLS}
    rows = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
    assert report['source_inputs'] == rows
    for name, row in rows.items():
        assert sha((output / 'sources' / name).read_bytes()) == row['sha256']
    common.verify_compile(report['caller'], output / 'caller', 'workspace-lease', SOURCE, EXPORT)
    assert set(report['predecessors']) == {'activation'}
    common.verify_compile(report['predecessors']['activation'], output / 'activation',
                          'activation', ORIGINAL, 'f0')
    assert report['retained_machine_bodies'] == common.retained_machine_bodies(
        report['caller'], report['predecessors'])
    assert report['retained_machine_bodies']['activation']['bytes'] == 10570
    assert report['stack'] == stack_bound(report['caller'])
    assert report['object_paths'] == [report['caller']['path']]
    assert report['object_sha256'] == [report['caller']['object_sha256']]
    assert report['native_object_count'] == 1 and report['external_imports'] == 0
    assert report['compiler_calls'] == 4 and report['privileged_host_entries'] == 0
    assert report['guest_executions'] == 0 and report['runtime_qualified'] is False
    assert report['full_linux_acceptance'] == 'HOLD'
    assert not any(path.is_symlink() for path in output.rglob('*'))
    assert report['artifacts'] == artifacts(output)
    expected = {'sources/' + name for name in rows}
    expected |= {role + '/' + name for role, obj in
        [('caller', 'workspace-lease.o'), ('activation', 'activation.o')]
        for name in ('source.hepta', 'raw.o', obj, 'compile-0.stdout',
                     'compile-0.stderr', 'compile-1.stdout', 'compile-1.stderr')}
    assert set(report['artifacts']) == expected
    return report


def build(output, compiler_dir):
    output, compiler_dir = Path(output).resolve(), Path(compiler_dir).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='COMPILING', output=str(output))
    try:
        qualification = kernel.validate_compiler(compiler_dir)
        bound = binding()
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in inputs.items():
            target = output / 'sources' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            assert sha(target.read_bytes()) == row['sha256']
        compiler = compiler_dir / 'compiler-rebuilt-2'
        caller = common.compile_source(output / 'caller', 'workspace-lease', compiler, SOURCE.read_bytes(), EXPORT)
        predecessors = {'activation': common.compile_source(output / 'activation', 'activation',
                                                             compiler, ORIGINAL.read_bytes())}
        report.update(status='COMPILED', binding=bound, compiler=identity(compiler),
            compiler_qualification=qualification, source_inputs=inputs,
            tools={name: identity(shutil.which(name)) for name in TOOLS}, caller=caller,
            predecessors=predecessors, object_paths=[caller['path']],
            object_sha256=[caller['object_sha256']], native_object_count=1, external_imports=0,
            retained_machine_bodies=common.retained_machine_bodies(caller, predecessors),
            stack=stack_bound(caller), compiler_calls=4, privileged_host_entries=0,
            guest_executions=0, runtime_qualified=False, full_linux_acceptance='HOLD')
        report['artifacts'] = artifacts(output)
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        report['artifacts'] = artifacts(output)
        write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel-compiler-dir', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-report', type=Path)
    args = parser.parse_args()
    if args.verify_report:
        assert args.output is None and args.kernel_compiler_dir is None
        report = verify(args.verify_report)
    else:
        assert args.output and args.kernel_compiler_dir
        report = build(args.output, args.kernel_compiler_dir)
    print(json.dumps(dict(status=report['status'], native_objects=1,
        stack_required=report['stack']['required_reservation_bytes'],
        retained_activation_bytes=report['retained_machine_bodies']['activation']['bytes'])))


if __name__ == '__main__':
    main()
