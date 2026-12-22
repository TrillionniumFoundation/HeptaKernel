#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build route-aware COMPLETE and a separate original ordinary TLS admission object."""
from __future__ import annotations
import argparse, json, shutil, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback TLS checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_default_task_callback_route_tls_v6 as author
import default_task_callback_complete_tls_v5_build_support as original_v5
import disk_init_tls_frame_build_support as tls_frame_native
import default_task_tls_authority_pit_v3_build_support as pit
import default_task_callback_tls_v4_build_support as predecessor
sha, identity, elf = pit.sha, pit.identity, pit.elf
owner, prelink = pit.owner, pit.prelink
ROLES = (*pit.ROLES, 'callback_complete')
EXPORTS = (*pit.EXPORTS, *author.EXPORTS)
SCHEMA = 'heptakernel.default-task-callback-route-tls-v6-native.v1'


def source_paths():
    return sorted(set(original_v5.source_paths()) | set(tls_frame_native.source_paths()) | {
        Path(__file__).resolve(), Path(author.__file__).resolve(), author.SOURCE, author.ABI,
        ROOT / 'src/disk_init_nonblock.hepta', ROOT / 'compatibility/disk-init-nonblock-abi.json'})


def source_binding():
    raw, contract = author.compose()
    assert author.SOURCE.read_bytes() == raw
    assert author.ABI.read_bytes() == (json.dumps(contract, sort_keys=True, indent=2) + '\n').encode()
    return dict(source=identity(author.SOURCE), abi=identity(author.ABI),
                author=identity(author.__file__), contract=contract)


def inspect_new(role, row):
    assert role == 'callback_complete'
    raw = Path(row['path']).read_bytes(); parsed = elf(raw)
    records = owner.abi_records(Path(row['path']))
    assert records == row['abi'] and sha(raw) == row['object_sha256']
    body = parsed['sections']['.text']['data']
    assert len(body) == row['text_bytes'] and sha(body) == row['text_sha256']
    fields = ('name', 'kind', 'parameters', 'result', 'effects', 'register_words', 'calls', 'contract')
    expected = [[author.COMPLETE, 2, [6, 7, 7], 1, 14, 6, 0, 1]]
    kinds = {'readbuf': 6, 'mutbuf': 7, 'u32': 3, 'u64': 1}
    for name, params, effects in author.IMPORTS:
        arguments = [kinds[p] for p in params.split(',')]
        expected.append([name, 1, arguments, 1, 14, sum(2 if p in (6, 7) else 1 for p in arguments), 1, 1])
    targets = {name for name, _, _ in author.IMPORTS}
    assert [[r[key] for key in fields] for r in records] == expected
    assert {r['name'] for r in parsed['records'] if r['name'] and r['section'] == 0} == targets
    assert parsed['sections']['.rela.text']['size'] == 24 * len(targets)
    return dict(abi=records, text_bytes=len(body), text_sha256=sha(body), external_calls=len(targets))


def inventory(output):
    return pit.inventory(output)


def build_prepare(output, previous):
    """Compile the unchanged closed admission object, without privileged imports."""
    output = Path(output); output.mkdir()
    source = author.tls_frame.ADMIT
    compiled = owner.compile_source(output, Path(previous['disjoint_compiler']['path']),
                                    source.read_bytes(), name='tls-frame-admission')
    obj = Path(compiled['path']); raw = obj.read_bytes()
    inspected = tls_frame_native.inspect_admission(raw, obj)
    library = output / 'original-tls-frame-admission.so'
    with prelink.admitted_objects(output / 'admission', [str(obj)], [sha(raw)],
            Path(previous['core_compiler']['path'])) as admitted:
        command = [shutil.which('ld'), '-shared', '-Bsymbolic', '--no-undefined',
                   '-z', 'noexecstack', '-o', str(library), *map(str, admitted['paths'])]
        result = subprocess.run(command, pass_fds=admitted['descriptors'], capture_output=True, timeout=60)
        (output / 'link.stdout').write_bytes(result.stdout)
        (output / 'link.stderr').write_bytes(result.stderr)
        (output / 'link-command.json').write_text(json.dumps(command) + '\n')
        assert result.returncode == 0 and not result.stderr, result.stderr
        graph, gate = admitted['inventory'], admitted['gate']
        assert (graph['objects'], graph['records'], graph['calls']) == (1, 2, 0)
        binding = pit.original_host.bind_shared(admitted['payloads'], library)
    exports = (author.tls_frame.PREPARE, author.tls_frame.FINISH)
    stack = pit.original_host.native.restore.frame.original.measure_stack(library, entry_points=exports)
    report = dict(output=str(output), source=identity(source), compiled=compiled,
        contract=inspected, library=identity(library), admission=graph, gate=gate,
        text_binding=binding, stack=stack, original_source_unchanged=True,
        actual_subject_compiler_invocations=2, actual_gate_compiler_invocations=1,
        subject_calls=0, privileged_calls=0)
    return verify_prepare(report, previous)


def verify_prepare(report, previous):
    output = Path(report['output']); source = author.tls_frame.ADMIT
    assert report['source'] == identity(source)
    compiled = report['compiled']; path = Path(compiled['path']); raw = path.read_bytes()
    assert sha(raw) == compiled['object_sha256']
    assert compiled['source_sha256'] == sha(source.read_bytes())
    assert compiled['compiler_sha256'] == previous['disjoint_compiler']['sha256']
    assert compiled['empty_PATH_identical_compiles'] == 2
    assert path.with_suffix('.hepta').read_bytes() == source.read_bytes()
    for number in range(2):
        assert path.with_name(f'{path.stem}.compile-{number}.stdout').read_bytes() == raw
        assert not path.with_name(f'{path.stem}.compile-{number}.stderr').read_bytes()
    assert tls_frame_native.inspect_admission(raw, path) == report['contract']
    assert report['contract']['records'] == compiled['abi']
    assert report['contract']['text_bytes'] == compiled['text_bytes']
    assert report['contract']['text_sha256'] == compiled['text_sha256']
    assert (output / 'admission/objects.bundle').read_bytes() == prelink.bundle([raw])
    graph = prelink.inspect_order([raw], (output / 'admission/gate-output.bin').read_bytes())
    assert graph == report['admission'] and (graph['objects'], graph['records'], graph['calls']) == (1, 2, 0)
    assert report['library'] == identity(report['library']['path'])
    assert pit.original_host.bind_shared([raw], report['library']['path']) == report['text_binding']
    exports = (author.tls_frame.PREPARE, author.tls_frame.FINISH)
    assert pit.original_host.native.restore.frame.original.measure_stack(
        report['library']['path'], entry_points=exports) == report['stack']
    assert set(report['stack']['exports']) == set(exports)
    assert report['stack']['required_stack_bytes'] <= 65536
    assert report['original_source_unchanged'] is True
    assert (report['actual_subject_compiler_invocations'], report['actual_gate_compiler_invocations'],
            report['subject_calls'], report['privileged_calls']) == (2, 1, 0, 0)
    return report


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
        for role, source in (('callback_complete', author.SOURCE),):
            objects[role] = owner.compile_source(object_dir, compiler, source.read_bytes(), name=role.replace('_', '-'))
            inspect_new(role, objects[role])
        rows = [objects[role] for role in ROLES]
        library = output / 'default-task-callback-route-tls-v6.so'
        with prelink.admitted_objects(output / 'admission', [r['path'] for r in rows],
                [r['object_sha256'] for r in rows], Path(previous['core_compiler']['path'])) as admitted:
            command = [shutil.which('ld'), '-shared', '-Bsymbolic', '--no-undefined',
                       '-z', 'noexecstack', '-o', str(library), *map(str, admitted['paths'])]
            result = subprocess.run(command, pass_fds=admitted['descriptors'], capture_output=True, timeout=60)
            (output / 'link.stdout').write_bytes(result.stdout); (output / 'link.stderr').write_bytes(result.stderr)
            (output / 'link-command.json').write_text(json.dumps(command) + '\n')
            assert result.returncode == 0 and not result.stderr, result.stderr
            graph, gate = admitted['inventory'], admitted['gate']
            assert (graph['objects'], graph['records'], graph['calls']) == (5, 31, 7)
            text_binding = pit.original_host.bind_shared(admitted['payloads'], library)
        stack = pit.original_host.native.restore.frame.original.measure_stack(library, entry_points=EXPORTS)
        prepare = build_prepare(output / 'tls-frame-prepare', previous)
        report.update(status='COMPILED', authority_native_report=previous_id,
            source_binding=binding, source_inputs=sources, objects=objects, object_roles=list(ROLES),
            core_compiler=previous['core_compiler'], disjoint_compiler=previous['disjoint_compiler'],
            admission=graph, gate=gate, library=identity(library), text_binding=text_binding, stack=stack,
            retained_whole_objects=4, newly_compiled_objects=2, new_source_objects=1,
            original_closed_objects_compiled=1, actual_subject_compiler_invocations=4,
            actual_gate_compiler_invocations=2, actual_total_compiler_invocations=6,
            ordinary_tls_prepare=prepare,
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
            source = author.SOURCE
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
    assert graph == report['admission'] and (graph['objects'], graph['records'], graph['calls']) == (5, 31, 7)
    assert report['library'] == identity(report['library']['path'])
    assert pit.original_host.bind_shared([raws[i] for i in graph['order']], report['library']['path']) == report['text_binding']
    assert pit.original_host.native.restore.frame.original.measure_stack(report['library']['path'], entry_points=EXPORTS) == report['stack']
    assert set(report['stack']['exports']) == set(EXPORTS) and len(EXPORTS) == 24
    assert report['stack']['required_stack_bytes'] <= 65536
    assert (report['retained_whole_objects'], report['newly_compiled_objects'], report['new_source_objects'],
            report['original_closed_objects_compiled'], report['actual_subject_compiler_invocations'],
            report['actual_gate_compiler_invocations'], report['actual_total_compiler_invocations']) == (4, 2, 1, 1, 4, 2, 6)
    verify_prepare(report['ordinary_tls_prepare'], previous)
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
