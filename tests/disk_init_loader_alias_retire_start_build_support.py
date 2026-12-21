#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh native qualification of the loader-alias retirement coordinator.

Production privileged text is only compiled, decoded and byte-bound here.
No ordinary-gate extension or complete default-runtime qualification is claimed.
"""
from __future__ import annotations
import argparse
import ast
import json
from pathlib import Path
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Loader-alias qualification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_loader_alias_retire_start as author
import disk_init_syscall_start_build_support as common
import disk_init_loader_alias_retire_build_support as original

SOURCE = ROOT / author.SOURCE
ABI = ROOT / author.ABI
EXPORT = author.EXPORT
SCHEMA = 'heptakernel.disk-init-loader-alias-retire-start-native.v1'
PROFILE = 'hepta.hia.program.kernel-tlb.v1'
sha, identity, write_json, elf = common.sha, common.identity, common.write_json, common.elf
TOOLS = common.TOOLS
COMPILES = (('caller', 'loader-alias-start', SOURCE, EXPORT),
            ('provider', 'provider', ROOT / author.ORIGINAL, 'f0'))


def local_python_closure(paths):
    found, todo = set(), list(paths)
    while todo:
        path = Path(todo.pop()).resolve()
        if path in found:
            continue
        assert path.is_file() and path.is_relative_to(ROOT), str(path)
        found.add(path)
        if path.suffix != '.py':
            continue
        tree = ast.parse(path.read_text(), filename=str(path))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module.split('.')[0])
        for name in names:
            for directory in (ROOT / 'tests', ROOT / 'tools', ROOT):
                candidate = directory / (name + '.py')
                if candidate.is_file():
                    todo.append(candidate)
                    break
    return sorted(found)


def source_paths():
    return local_python_closure({
        Path(__file__).resolve(), Path(author.__file__).resolve(), SOURCE, ABI,
        ROOT / author.ORIGINAL, ROOT / author.BOOT,
        ROOT / 'tests/test_disk_init_boot_stack_repeat_decode.py',
        *original.source_paths(), *common.source_paths()})


def source_binding():
    assert SOURCE.read_bytes() == author.source()
    contract = json.loads(ABI.read_bytes())
    assert contract == author.contract()
    assert contract['profile'] == PROFILE and contract['export'] == EXPORT
    return dict(source=identity(SOURCE), abi=identity(ABI), contract=contract,
                exact_private_source_derivation=True,
                original_provider=original.source_binding())


def snapshot_sources(output, paths):
    rows = {}
    for path in paths:
        relative = str(path.relative_to(ROOT))
        rows[relative] = identity(path)
        target = output / 'inputs' / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as stream:
            stream.write(path.read_bytes())
    return rows


def verify_sources(output, rows, paths):
    want = {str(path.relative_to(ROOT)): identity(path) for path in paths}
    assert rows == want, 'current source closure'
    for relative, row in rows.items():
        data = (output / 'inputs' / relative).read_bytes()
        assert len(data) == row['bytes'] and sha(data) == row['sha256'], relative


def artifact_paths(output, source_rows):
    result = {str(Path(role) / name): output / role / name
              for role, object_name, _, _ in COMPILES
              for name in ('source.hepta', 'raw.o', object_name + '.o',
                           'compile-0.stdout', 'compile-0.stderr',
                           'compile-1.stdout', 'compile-1.stderr')}
    result.update({'inputs/' + relative: output / 'inputs' / relative
                   for relative in source_rows})
    return result


def verify(report):
    if not isinstance(report, dict):
        report = json.loads(Path(report).read_bytes())
    assert report['schema'] == SCHEMA and report['status'] == 'COMPILED'
    output = Path(report['output']).resolve()
    assert str(output) == report['output']
    assert report['binding'] == source_binding()
    assert report['compiler'] == identity(report['compiler']['path'])
    assert report['compiler_qualification'] == common.kernel.validate_compiler(
        Path(report['compiler']['path']).parent)
    assert report['tools'] == {name: identity(shutil.which(name)) for name in TOOLS}
    verify_sources(output, report['source_inputs'], source_paths())
    for role, name, source, export in COMPILES:
        common.verify_compile(report[role], output / role, name, source, export)
    assert report['retained_machine_bodies'] == common.retained_machine_bodies(
        report['caller'], {'provider': report['provider']})
    assert report['stack'] == common.stack_bound(report['caller'])
    assert report['native_object_count'] == 1 and report['external_imports'] == 0
    assert report['object_paths'] == [report['caller']['path']]
    assert report['object_sha256'] == [report['caller']['object_sha256']]
    assert report['new_ordinary_graphs'] == 0
    assert report['mixed_native_prelink_gate_claimed'] is False
    assert report['default_runtime_qualified'] is False
    assert report['production_privileged_host_entries'] == report['guest_executions'] == 0
    assert report['full_linux_acceptance'] == 'HOLD'
    paths = artifact_paths(output, report['source_inputs'])
    found = {str(path.relative_to(output)) for path in output.rglob('*')
             if path.is_file() and path != output / 'report.json'}
    assert found == set(paths) == set(report['artifacts'])
    assert not any(path.is_symlink() for path in output.rglob('*'))
    assert report['artifacts'] == {name: identity(path) for name, path in paths.items()}
    return report


def build(output, kernel_compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    compiler_dir = Path(kernel_compiler_dir).resolve()
    compiler = compiler_dir / 'compiler-rebuilt-2'
    report = dict(schema=SCHEMA, status='COMPILING', output=str(output),
                  production_privileged_host_entries=0, guest_executions=0,
                  default_runtime_qualified=False, full_linux_acceptance='HOLD')
    try:
        report.update(binding=source_binding(), compiler=identity(compiler),
                      compiler_qualification=common.kernel.validate_compiler(compiler_dir),
                      tools={name: identity(shutil.which(name)) for name in TOOLS},
                      source_inputs=snapshot_sources(output, source_paths()))
        for role, name, source, export in COMPILES:
            report[role] = common.compile_source(output / role, name, compiler,
                source.read_bytes(), None if export == 'f0' else export)
        report.update(status='COMPILED', native_object_count=1, external_imports=0,
            object_paths=[report['caller']['path']],
            object_sha256=[report['caller']['object_sha256']],
            new_ordinary_graphs=0, mixed_native_prelink_gate_claimed=False,
            retained_machine_bodies=common.retained_machine_bodies(
                report['caller'], {'provider': report['provider']}),
            stack=common.stack_bound(report['caller']))
        report['artifacts'] = {name: identity(path) for name, path in
                              artifact_paths(output, report['source_inputs']).items()}
        verify(report)
    except BaseException as exc:
        report.update(status='FAIL', error=repr(exc))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel-compiler-dir', type=Path)
    p.add_argument('--output', type=Path)
    p.add_argument('--verify-only', type=Path)
    args = p.parse_args()
    if args.verify_only:
        report = verify(args.verify_only)
    else:
        if not args.output or not args.kernel_compiler_dir:
            p.error('build requires --output and --kernel-compiler-dir')
        report = build(args.output, args.kernel_compiler_dir)
    print(json.dumps(dict(status=report['status'], native_object_count=1,
        required_stack_bytes=report['stack']['required_reservation_bytes'],
        capacity_bytes=65536,
        retained_machine_bytes=report['retained_machine_bodies']['provider']['bytes'],
        production_privileged_host_entries=0, guest_executions=0)))


if __name__ == '__main__':
    main()
