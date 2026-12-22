#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a strictly ordinary four-object TLS PIT authority/transfer graph."""
from __future__ import annotations
import argparse, json, shutil, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS PIT checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_default_task_tls_authority_pit_v3 as author
import default_task_authority_build_support as original
import test_default_task_tls_authority_v2_host as original_host
import tls_taskpair_transfer_pit_v3_build_support as transfer_build
owner, raw_wait = original.raw_wait.owner, original.raw_wait
sha, identity, elf = owner.sha, owner.identity, owner.elf
prelink = original_host.prelink
ROLES = ('task_authority', 'raw_wait', 'task_terminal', 'transfer')
EXPORTS = (*author.EXPORTS, *raw_wait.EXPORTS, *transfer_build.EXPORTS)
SCHEMA = 'heptakernel.default-task-tls-authority-pit-v3-native.v1'


def source_paths():
    return sorted(set(original.source_paths()) | set(transfer_build.source_paths())
                  | set(original_host.source_paths()) | {
                      Path(__file__).resolve(), Path(author.__file__).resolve(),
                      Path(author.prior.__file__).resolve(), author.SOURCE, author.ABI,
                      author.prior.SOURCE, author.prior.ABI})


def source_binding():
    source, contract = author.compose()
    assert author.SOURCE.read_bytes() == source
    assert author.ABI.read_bytes() == (json.dumps(contract, sort_keys=True, indent=2) + '\n').encode()
    return dict(source=identity(author.SOURCE), abi=identity(author.ABI),
                author=identity(author.__file__), contract=contract,
                transfer=transfer_build.source_binding())


def inspect_authority(row):
    path = Path(row['path']); raw = path.read_bytes()
    assert sha(raw) == row['object_sha256']
    parsed, records = elf(raw), owner.abi_records(path)
    fields = ('name', 'kind', 'parameters', 'result', 'effects', 'register_words', 'calls', 'contract')
    expected = []
    for i, record in enumerate(original.RECORDS[:7]):
        item = list(record); item[0] = author.prior.EXPORTS[i]
        if i == 5: item[2], item[5] = [7, 6], 4
        expected.append(item)
    expected.extend(([author.CAPTURE, 2, [6, 6, 7], 1, 14, 6, 0, 1],
                     [author.SCHEDULE, 2, [7], 1, 14, 2, 0, 1]))
    expected.extend(original.RECORDS[7:])
    assert [[r[key] for key in fields] for r in records] == expected
    assert records == row['abi']
    assert {r['name'] for r in parsed['records'] if r['name'] and r['section'] == 0} == set(original.IMPORTS)
    assert parsed['sections']['.rela.text']['size'] == 72
    assert parsed['sections']['.text']['size'] == row['text_bytes']
    return dict(records=records, text_bytes=row['text_bytes'], text_sha256=row['text_sha256'])


def inventory(output):
    return {str(path.relative_to(output)): identity(path)
            for path in sorted(Path(output).rglob('*'))
            if path.is_file() and path != Path(output) / 'report.json'}


def build(output, core_compiler, disjoint_compiler_dir):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
                  host_subject_calls=0, host_privileged_calls=0, guest_executions=0,
                  subject_library_loaded=False, default_runtime_connected=False,
                  ordinary_success_authenticates_hardware=False, full_linux_acceptance='HOLD')
    try:
        core = Path(core_compiler).resolve(); directory = Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes()) == json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        qualification = owner.disjoint.validate_compiler(directory)
        compiler = directory / 'compiler-rebuilt-2'; binding = source_binding()
        sources = {str(p.relative_to(ROOT)): identity(p) for p in source_paths()}
        for name, row in sources.items():
            path = output / 'inputs' / name; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / name).read_bytes())
            assert identity(path)['sha256'] == row['sha256']
        object_dir = output / 'objects'; object_dir.mkdir()
        specifications = (('task_authority', author.SOURCE), ('raw_wait', raw_wait.SOURCE),
                          ('task_terminal', owner.SOURCE), ('transfer', transfer_build.author.SOURCE))
        objects = {}
        for role, source in specifications:
            objects[role] = owner.compile_source(object_dir, compiler, source.read_bytes(), name=role.replace('_', '-'))
        inspect_authority(objects['task_authority']); raw_wait.inspect_caller(objects['raw_wait'])
        owner.inspect_object(objects['task_terminal'])
        transfer_contract = transfer_build.inspect(objects['transfer']['path'])
        assert objects['raw_wait']['object_sha256'] == original.RAW_OBJECT_SHA256
        assert objects['task_terminal']['object_sha256'] == raw_wait.PROVIDER_OBJECT_SHA256
        rows = [objects[role] for role in ROLES]; library = output / 'default-task-tls-authority-pit-v3.so'
        with prelink.admitted_objects(output / 'admission', [r['path'] for r in rows],
                [r['object_sha256'] for r in rows], core) as admitted:
            command = [shutil.which('ld'), '-shared', '-Bsymbolic', '--no-undefined',
                       '-z', 'noexecstack', '-o', str(library), *map(str, admitted['paths'])]
            result = subprocess.run(command, pass_fds=admitted['descriptors'], capture_output=True, timeout=60)
            (output / 'link.stdout').write_bytes(result.stdout); (output / 'link.stderr').write_bytes(result.stderr)
            (output / 'link-command.json').write_text(json.dumps(command) + '\n')
            assert result.returncode == 0 and not result.stderr, result.stderr
            graph, gate = admitted['inventory'], admitted['gate']
            assert (graph['objects'], graph['records'], graph['calls']) == (4, 27, 4)
            text_binding = original_host.bind_shared(admitted['payloads'], library)
        stack = original_host.native.restore.frame.original.measure_stack(library, entry_points=EXPORTS)
        report.update(status='COMPILED', source_binding=binding, source_inputs=sources,
                      core_compiler=identity(core), disjoint_compiler=identity(compiler),
                      disjoint_qualification=qualification, objects=objects, object_roles=list(ROLES),
                      transfer_contract=transfer_contract, admission=graph, gate=gate,
                      library=identity(library), text_binding=text_binding, stack=stack,
                      artifacts=inventory(output))
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def verify(report):
    assert report['schema'] == SCHEMA and report['status'] == 'COMPILED'
    output = Path(report['output']); assert report['source_binding'] == source_binding()
    assert set(report['source_inputs']) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for name, row in report['source_inputs'].items():
        assert identity(ROOT / name) == row
        assert (output / 'inputs' / name).read_bytes() == (ROOT / name).read_bytes()
    for name in ('core_compiler', 'disjoint_compiler'):
        assert identity(report[name]['path']) == report[name]
    assert report['core_compiler']['sha256'] == json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
    assert report['disjoint_qualification'] == owner.disjoint.validate_compiler(Path(report['disjoint_compiler']['path']).parent)
    objects = report['objects']
    assert report['object_roles'] == list(ROLES) and set(objects) == set(ROLES)
    sources = (author.SOURCE, raw_wait.SOURCE, owner.SOURCE, transfer_build.author.SOURCE)
    raws = []
    for role, source in zip(ROLES, sources, strict=True):
        row = objects[role]; path = Path(row['path']); raw = path.read_bytes()
        assert sha(raw) == row['object_sha256'] and row['source_sha256'] == sha(source.read_bytes())
        assert row['compiler_sha256'] == report['disjoint_compiler']['sha256']
        assert row['empty_PATH_identical_compiles'] == 2
        assert path.with_suffix('.hepta').read_bytes() == source.read_bytes()
        for n in range(2):
            assert path.with_name(f'{path.stem}.compile-{n}.stdout').read_bytes() == raw
            assert not path.with_name(f'{path.stem}.compile-{n}.stderr').read_bytes()
        raws.append(raw)
    inspect_authority(objects['task_authority']); raw_wait.inspect_caller(objects['raw_wait'])
    owner.inspect_object(objects['task_terminal'])
    assert transfer_build.inspect(objects['transfer']['path']) == report['transfer_contract']
    assert objects['raw_wait']['object_sha256'] == original.RAW_OBJECT_SHA256
    assert objects['task_terminal']['object_sha256'] == raw_wait.PROVIDER_OBJECT_SHA256
    assert (output / 'admission/objects.bundle').read_bytes() == prelink.bundle(raws)
    graph = prelink.inspect_order(raws, (output / 'admission/gate-output.bin').read_bytes())
    assert graph == report['admission'] and (graph['objects'], graph['records'], graph['calls']) == (4, 27, 4)
    assert identity(report['library']['path']) == report['library']
    assert original_host.bind_shared([raws[index] for index in graph['order']], report['library']['path']) == report['text_binding']
    assert original_host.native.restore.frame.original.measure_stack(report['library']['path'], entry_points=EXPORTS) == report['stack']
    assert set(report['stack']['exports']) == set(EXPORTS) and len(EXPORTS) == 23
    assert inventory(output) == report['artifacts']
    assert report['subject_library_loaded'] is report['default_runtime_connected'] is False
    assert report['host_subject_calls'] == report['host_privileged_calls'] == report['guest_executions'] == 0
    assert report['ordinary_success_authenticates_hardware'] is False and report['full_linux_acceptance'] == 'HOLD'
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('output', 'core-compiler', 'disjoint-compiler-dir', 'verify'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.verify:
        report = verify(json.loads(args.verify.read_bytes()))
    else:
        assert args.output and args.core_compiler and args.disjoint_compiler_dir
        report = build(args.output, args.core_compiler, args.disjoint_compiler_dir)
    print(json.dumps(dict(status=report['status'], graph=report['admission'],
                         required_stack_bytes=report['stack']['required_stack_bytes'],
                         host_subject_calls=0, guest_executions=0), sort_keys=True))


if __name__ == '__main__':
    main()
