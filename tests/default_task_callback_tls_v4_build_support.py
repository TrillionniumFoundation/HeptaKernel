#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build ordinary callback completion with complete retained authority providers."""
from __future__ import annotations
import argparse, json, shutil, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback TLS checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_default_task_callback_tls_v4 as author
import default_task_tls_authority_pit_v3_build_support as pit
import disk_init_callback_finish_build_support as finish
sha, identity, elf = pit.sha, pit.identity, pit.elf
owner, prelink = pit.owner, pit.prelink
ROLES = (*pit.ROLES, 'callback_finish', 'callback')
EXPORTS = (*pit.EXPORTS, finish.EXPORT, *author.EXPORTS)
SCHEMA = 'heptakernel.default-task-callback-tls-v4-native.v1'


def source_paths():
    return sorted(set(pit.source_paths()) | set(finish.source_paths()) | {
        Path(__file__).resolve(), Path(author.__file__).resolve(), author.SOURCE, author.ABI,
        ROOT / 'src/disk_init_callback_observe.hepta',
        ROOT / 'compatibility/disk-init-callback-observe-abi.json'})


def source_binding():
    raw, contract = author.compose()
    assert author.SOURCE.read_bytes() == raw
    assert author.ABI.read_bytes() == (json.dumps(contract, sort_keys=True, indent=2) + '\n').encode()
    observe_path = ROOT / 'compatibility/disk-init-callback-observe-abi.json'
    observe = json.loads(observe_path.read_bytes())
    observe_source = ROOT / observe['source']
    assert sha(observe_source.read_bytes()) == observe['source_sha256']
    assert observe['callback_phase'] == 12 and observe['counter_wrap'] is True
    assert observe['runtime_fields']['callback_count'] == 32
    return dict(source=identity(author.SOURCE), abi=identity(author.ABI),
                author=identity(author.__file__), contract=contract,
                pending_observe=dict(source=identity(observe_source), abi=identity(observe_path), contract=observe),
                finish=finish.source_binding())


def inspect_new(role, row):
    raw = Path(row['path']).read_bytes(); parsed = elf(raw)
    records = owner.abi_records(Path(row['path']))
    assert records == row['abi'] and sha(raw) == row['object_sha256']
    text = parsed['sections']['.text']['data']
    assert len(text) == row['text_bytes'] and sha(text) == row['text_sha256']
    fields = ('name', 'kind', 'parameters', 'result', 'effects', 'register_words', 'calls', 'contract')
    if role == 'callback_finish':
        expected = [[finish.EXPORT, 2, [6, 7, 1], 1, 14, 5, 0, 1]]
        targets = set()
    else:
        assert role == 'callback'
        expected = [[author.COMPLETE, 2, [6, 7, 7], 1, 14, 6, 0, 1],
                    [author.RETURN, 2, [7, 6, 7], 1, 14, 6, 0, 1]]
        kinds = {'readbuf': 6, 'mutbuf': 7, 'u32': 3, 'u64': 1}
        for name, params, effects in author.IMPORTS:
            arguments = [kinds[p] for p in params.split(',')]
            expected.append([name, 1, arguments, 1, 14 if 'write' in effects else 10,
                             sum(2 if p in (6, 7) else 1 for p in arguments), 1, 1])
        targets = {name for name, _, _ in author.IMPORTS}
    assert [[r[key] for key in fields] for r in records] == expected
    assert {r['name'] for r in parsed['records'] if r['name'] and r['section'] == 0} == targets
    assert parsed['sections']['.rela.text']['size'] == 24 * len(targets)
    return dict(abi=records, text_bytes=len(text), text_sha256=sha(text), external_calls=len(targets))


def inventory(output):
    return pit.inventory(output)


def build(output, authority_native_report):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output),
                  host_subject_calls=0, host_privileged_calls=0, guest_executions=0,
                  subject_library_loaded=False, full_bridge_executions=0,
                  default_runtime_connected=False, ordinary_receipt_authenticates_origin=False,
                  full_linux_acceptance='HOLD')
    try:
        previous_id = identity(authority_native_report)
        previous = pit.verify(json.loads(Path(authority_native_report).read_bytes()))
        (output / 'authority-native-report.json').write_bytes(Path(authority_native_report).read_bytes())
        binding = source_binding()
        sources = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name in sources:
            path = output / 'inputs' / name; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / name).read_bytes())
        object_dir = output / 'objects'; object_dir.mkdir()
        objects = {}
        for role in pit.ROLES:
            original = previous['objects'][role]; path = object_dir / ('retained-' + role + '.o')
            path.write_bytes(Path(original['path']).read_bytes())
            objects[role] = dict(original, path=str(path), retained_original=identity(original['path']))
        compiler = Path(previous['disjoint_compiler']['path'])
        for role, source in (('callback_finish', finish.SOURCE), ('callback', author.SOURCE)):
            objects[role] = owner.compile_source(object_dir, compiler, source.read_bytes(), name=role.replace('_', '-'))
            inspect_new(role, objects[role])
        rows = [objects[role] for role in ROLES]
        library = output / 'default-task-callback-tls-v4.so'
        with prelink.admitted_objects(output / 'admission', [r['path'] for r in rows],
                [r['object_sha256'] for r in rows], Path(previous['core_compiler']['path'])) as admitted:
            command = [shutil.which('ld'), '-shared', '-Bsymbolic', '--no-undefined',
                       '-z', 'noexecstack', '-o', str(library), *map(str, admitted['paths'])]
            result = subprocess.run(command, pass_fds=admitted['descriptors'], capture_output=True, timeout=60)
            (output / 'link.stdout').write_bytes(result.stdout); (output / 'link.stderr').write_bytes(result.stderr)
            (output / 'link-command.json').write_text(json.dumps(command) + '\n')
            assert result.returncode == 0 and not result.stderr, result.stderr
            graph, gate = admitted['inventory'], admitted['gate']
            assert (graph['objects'], graph['records'], graph['calls']) == (6, 35, 9)
            text_binding = pit.original_host.bind_shared(admitted['payloads'], library)
        stack = pit.original_host.native.restore.frame.original.measure_stack(library, entry_points=EXPORTS)
        report.update(status='COMPILED', authority_native_report=previous_id,
            source_binding=binding, source_inputs=sources, objects=objects, object_roles=list(ROLES),
            core_compiler=previous['core_compiler'], disjoint_compiler=previous['disjoint_compiler'],
            admission=graph, gate=gate, library=identity(library), text_binding=text_binding, stack=stack,
            retained_whole_objects=4, newly_compiled_objects=2, actual_new_compiler_executions=4,
            artifacts=inventory(output))
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def verify(report):
    assert report['schema'] == SCHEMA and report['status'] == 'COMPILED'
    output = Path(report['output']); previous_id = report['authority_native_report']
    assert identity(previous_id['path']) == previous_id
    previous = pit.verify(json.loads(Path(previous_id['path']).read_bytes()))
    assert (output / 'authority-native-report.json').read_bytes() == Path(previous_id['path']).read_bytes()
    assert report['source_binding'] == source_binding()
    assert set(report['source_inputs']) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for name, row in report['source_inputs'].items():
        assert identity(ROOT / name) == row
        assert (output / 'inputs' / name).read_bytes() == (ROOT / name).read_bytes()
    assert report['core_compiler'] == previous['core_compiler']
    assert report['disjoint_compiler'] == previous['disjoint_compiler']
    objects = report['objects']; assert report['object_roles'] == list(ROLES) and set(objects) == set(ROLES)
    raws = []
    for role in ROLES:
        row = objects[role]; path = Path(row['path']); raw = path.read_bytes()
        assert sha(raw) == row['object_sha256']
        if role in pit.ROLES:
            old = previous['objects'][role]
            assert raw == Path(old['path']).read_bytes()
            assert row == dict(old, path=str(path), retained_original=identity(old['path']))
        else:
            source = finish.SOURCE if role == 'callback_finish' else author.SOURCE
            inspect_new(role, row)
            assert row['source_sha256'] == sha(source.read_bytes())
            assert row['compiler_sha256'] == report['disjoint_compiler']['sha256']
            assert row['empty_PATH_identical_compiles'] == 2
            assert path.with_suffix('.hepta').read_bytes() == source.read_bytes()
            for n in range(2):
                assert path.with_name(f'{path.stem}.compile-{n}.stdout').read_bytes() == raw
                assert not path.with_name(f'{path.stem}.compile-{n}.stderr').read_bytes()
        raws.append(raw)
    assert (output / 'admission/objects.bundle').read_bytes() == prelink.bundle(raws)
    graph = prelink.inspect_order(raws, (output / 'admission/gate-output.bin').read_bytes())
    assert graph == report['admission'] and (graph['objects'], graph['records'], graph['calls']) == (6, 35, 9)
    assert report['library'] == identity(report['library']['path'])
    assert pit.original_host.bind_shared([raws[i] for i in graph['order']], report['library']['path']) == report['text_binding']
    assert pit.original_host.native.restore.frame.original.measure_stack(report['library']['path'], entry_points=EXPORTS) == report['stack']
    assert set(report['stack']['exports']) == set(EXPORTS) and len(EXPORTS) == 26
    assert report['stack']['required_stack_bytes'] <= 65536
    assert (report['retained_whole_objects'], report['newly_compiled_objects'], report['actual_new_compiler_executions']) == (4, 2, 4)
    assert inventory(output) == report['artifacts']
    assert report['host_subject_calls'] == report['host_privileged_calls'] == report['guest_executions'] == report['full_bridge_executions'] == 0
    assert report['subject_library_loaded'] is report['default_runtime_connected'] is report['ordinary_receipt_authenticates_origin'] is False
    assert report['full_linux_acceptance'] == 'HOLD'
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('output', 'authority-native-report', 'verify'):
        parser.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.verify:
        report = verify(json.loads(args.verify.read_bytes()))
    else:
        assert args.output and args.authority_native_report
        report = build(args.output, args.authority_native_report)
    print(json.dumps(dict(status=report['status'], graph=report['admission'],
        required_stack_bytes=report['stack']['required_stack_bytes'], host_subject_calls=0,
        full_bridge_executions=0, guest_executions=0), sort_keys=True))


if __name__ == '__main__': main()
