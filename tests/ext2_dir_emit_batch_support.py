#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original compiler gates and sealed four-object coordinator binding."""
from __future__ import annotations
import ctypes as C
import json, shutil, struct, sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('coordinator verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import ext2_dir_linear_support as linear
import bootstrap_hia_link_disjoint as disjoint
import author_ext2_dir_emit_batch as author
common = linear.common
snapshot = linear.snapshot
identity, sha, write_json = common.identity, common.sha, common.write_json
run_logged, elf, abi_records = common.run_logged, common.elf, common.abi_records
BufferStore, observe = linear.BufferStore, linear.observe
SOURCE = ROOT / 'src/ext2_dir_emit_batch.hepta'
ABI = ROOT / 'compatibility/native-ext2-dir-emit-batch-abi.json'
EXPORT = 'native_ext2_dir_emit_batch'
IMPORTS = [(name, parameters) for _, _, name, parameters in linear.modules()]

def source_paths():
    return sorted(set(linear.source_paths()) | set(disjoint.input_paths()) | {
        SOURCE, ABI, Path(author.__file__).resolve(), Path(__file__).resolve(),
        ROOT / 'tests/ext2_dir_emit_batch_reference.py', ROOT / 'tests/test_ext2_dir_emit_batch.py'})

def check_contract():
    contract = json.loads(ABI.read_bytes())
    assert contract['schema'] == 'heptakernel.native-ext2-dir-emit-batch-abi.v1'
    assert contract['export'] == EXPORT and contract['profile'] == 'hepta.hia.program.disjoint.v1'
    assert contract['parameters'] == ['image:readbuf', 'context:mutbuf', 'output:mutbuf']
    assert contract['effect_mask'] == 14 and contract['metadata_contract'] == 1
    assert contract['scalar_register_words'] == 6 and contract['batch_limit'] == 64
    assert contract['imports'] == [dict(name=n, parameters=p) for n, p in IMPORTS]
    assert contract['context'] == dict(exact_bytes=1312896,
        control=dict(inode=[0, 8], cursor=[8, 8], capacity=[16, 8], reserved=[24, 8]),
        scratch=dict(linear_request=[32, 8], snapshot_request=[40, 48], emitter_request=[88, 32],
                     unused_padding=[120, 8], linear_directory=[128, 1048576], snapshot_slots=[1048704, 264192]))
    assert not contract['default_runtime_integrated'] and contract['full_linux_acceptance'] == 'HOLD'
    expected, authorship = author.author(); assert SOURCE.read_bytes() == expected
    return dict(abi=identity(ABI), authorship=authorship, linear_contract=linear.check_contract())

def qualify(core, views, compiler_directory):
    tools = common.qualify(core, views)
    directory = Path(compiler_directory).resolve()
    qualified = disjoint.validate_compiler(directory)
    lock = disjoint.load_lock()
    assert sha(common.GATE_SOURCE.read_bytes()) == lock['prelink_source_sha256']
    tools.update(disjoint_binary=identity(directory / 'compiler-rebuilt-2'),
                 disjoint_original_report=identity(directory / 'report.json'),
                 disjoint_original_qualification=qualified)
    return tools

def check_coordinator_object(path):
    parsed = elf(Path(path).read_bytes()); records = abi_records(path)
    wanted = [(2, EXPORT, [6, 7, 7], 0)] + [(1, n, p, 1) for n, p in IMPORTS]
    assert len(records) == len(wanted) == 4
    for record, (kind, name, parameters, calls) in zip(records, wanted):
        assert record['kind'] == kind and record['name'] == name and record['parameters'] == parameters
        assert record['result'] == 1 and record['effects'] == 14 and record['register_words'] == 6
        assert record['calls'] == calls and record['contract'] == 1
        symbol = parsed['records'][record['symbol']]
        assert symbol['name'] == name
    exports = {name for name, row in parsed['symbols'].items() if row['info'] == 18 and row['section'] == 1}
    assert exports == {EXPORT}
    rel = parsed['sections']['.rela.text']['data']; assert len(rel) == 72
    targets = []
    for at in range(0, len(rel), 24):
        offset, info, addend = struct.unpack_from('<QQq', rel, at)
        assert info & 0xffffffff == 4 and addend == -4
        assert parsed['sections']['.text']['data'][offset - 1:offset + 4] == b'\xe8\0\0\0\0'
        targets.append(parsed['records'][info >> 32]['name'])
    assert sorted(targets) == sorted(n for n, _ in IMPORTS)
    assert all(row['size'] == 0 for name, row in parsed['sections'].items()
               if name.startswith('.rel') and name != '.rela.text')
    return parsed, records

def compile_twice(compiler, output, source, name):
    output.mkdir(parents=True, exist_ok=False)
    path = output / (name + '.hepta'); path.write_bytes(source)
    raws = [run_logged(output, name + '.compile-' + str(i), [compiler], stdin=source, env={'PATH': ''})
            for i in range(2)]
    assert raws[0] == raws[1] and raws[0].startswith(b'\x7fELF')
    obj = output / (name + '.o'); obj.write_bytes(raws[0])
    parsed, records = check_coordinator_object(obj)
    return dict(source=identity(path), object=identity(obj), compiler=identity(compiler), export=EXPORT,
        identical_real_compilations=2, abi=records,
        commands=[identity(output / (name + '.compile-' + str(i) + '.command.json')) for i in range(2)],
        statuses=[identity(output / (name + '.compile-' + str(i) + '.status.json')) for i in range(2)],
        outputs=[identity(output / (name + '.compile-' + str(i) + '.stdout')) for i in range(2)],
        text_bytes=len(parsed['sections']['.text']['data']), text_sha256=sha(parsed['sections']['.text']['data']))

def verify_compiled(compiled, source):
    snapshot.verify_compiled(compiled, source)
    assert compiled['export'] == EXPORT
    check_coordinator_object(compiled['object']['path'])

def text_binding(shared, objects):
    """Bind all four complete text sections, permitting only declared rel32."""
    final = elf(Path(shared).read_bytes())
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    text = final['sections']['.text']; bindings = []; intervals = []
    for path in objects:
        raw = Path(path).read_bytes(); original = elf(raw)
        entries = [(n, row) for n, row in original['symbols'].items() if row['info'] == 18 and row['section'] == 1]
        assert len(entries) == 1
        name, entry = entries[0]
        base = final['symbols'][name]['value'] - entry['value']
        expected = bytearray(original['sections']['.text']['data']); relocations = []
        for section, row in original['sections'].items():
            if section.startswith('.rel') and section != '.rela.text':
                assert row['size'] == 0
        rel = original['sections']['.rela.text']['data']
        assert len(rel) % 24 == 0
        for at in range(0, len(rel), 24):
            offset, info, addend = struct.unpack_from('<QQq', rel, at)
            target_name = original['records'][info >> 32]['name']
            assert info & 0xffffffff == 4 and addend == -4
            assert expected[offset - 1:offset + 4] == b'\xe8\0\0\0\0'
            target = final['symbols'][target_name]['value']
            displacement = target + addend - (base + offset)
            assert -(1 << 31) <= displacement < 1 << 31
            struct.pack_into('<i', expected, offset, displacement)
            relocations.append(dict(offset=offset, symbol=target_name, displacement=displacement))
        start = base - text['address']; stop = start + len(expected)
        assert 0 <= start <= stop <= text['size'] and text['data'][start:stop] == bytes(expected)
        assert all(stop <= left or right <= start for left, right in intervals)
        intervals.append((start, stop))
        bindings.append(dict(export=name, object_sha256=sha(raw), original_text_sha256=sha(original['sections']['.text']['data']),
            linked_text_sha256=sha(bytes(expected)), text_bytes=len(expected), linked_text_offset=start,
            only_declared_rel32_changed=True, relocations=relocations))
    assert len(bindings) == 4
    assert {row['export'] for row in bindings} == {EXPORT, *(n for n, _ in IMPORTS)}
    assert sum(len(row['relocations']) for row in bindings) == 3
    return dict(complete_object_text_bound=True, shared_sha256=sha(Path(shared).read_bytes()),
                final_text_bytes=text['size'], final_text_sha256=sha(text['data']), objects=bindings)

def load_bundle(shared, objects):
    bound = text_binding(shared, objects)
    final = elf(Path(shared).read_bytes()); text = final['sections']['.text']
    library = C.CDLL(str(Path(shared).resolve())); function = getattr(library, EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint64]
    function.restype = C.c_uint64
    base = C.cast(function, C.c_void_p).value - final['symbols'][EXPORT]['value']
    assert C.string_at(base + text['address'], text['size']) == text['data']
    return library, function, dict(text=bound, complete_loaded_text_unchanged=True)

def gate_header(result):
    assert len(result) == 256 and result[:8] == b'HIALVO01'
    assert struct.unpack_from('<QQQ', result, 8) == (4, 7, 3)
    order = list(struct.unpack_from('<4Q', result, 32))
    assert sorted(order) == [0, 1, 2, 3]
    assert all(order.index(provider) < order.index(0) for provider in (1, 2, 3))
    assert result[64:] == b'\0' * 192
    return order

def gate_observe(gate, payload, output, activity):
    activity['native_gate_call_attempts'] += 1
    code, result, workspace, memory = common.gate_call_guarded(gate, payload)
    activity['actual_native_gate_calls'] += 1
    (output / 'gate-output.bin').write_bytes(result); (output / 'gate-workspace.bin').write_bytes(workspace)
    write_json(output / 'gate-status.json', dict(actual_return=code, output=identity(output / 'gate-output.bin'),
        workspace=identity(output / 'gate-workspace.bin')))
    assert code == 0
    order = gate_header(result)
    return dict(prelink_code=code, native_gate_memory=memory, provider_before_caller_order=order,
                gate_status=identity(output / 'gate-status.json'),
                gate_output=identity(output / 'gate-output.bin'), gate_workspace=identity(output / 'gate-workspace.bin'))

def admit_link(gate, compiled, providers, output, activity):
    output.mkdir(parents=True, exist_ok=False)
    records = [compiled, *providers]; paths = [Path(row['object']['path']) for row in records]
    with common.sealed_objects(paths, [row['object']['sha256'] for row in records]) as sealed:
        payload = common.bundle(sealed['payloads']); (output / 'bundle.bin').write_bytes(payload)
        admitted = gate_observe(gate, payload, output, activity)
        shared = output / 'coordinator.so'
        run_logged(output, 'link', ['ld', '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack',
                   '-o', shared, *sealed['paths']], pass_fds=sealed['descriptors'])
        common.verify_originals(paths, sealed['payloads'])
    assert not run_logged(output, 'nm-shared', ['nm', '-u', shared]).strip()
    library, function, binding = load_bundle(shared, paths)
    return library, function, dict(shared=identity(shared), binding=binding,
        bundle=identity(output / 'bundle.bin'), same_sealed_bytes_admitted_and_linked=True,
        objects=[row['object'] for row in records], admitted_objects=4, admitted_abi_records=7,
        admitted_external_calls=3, **admitted)

def verify_linked(linked, compiled, providers):
    records = [compiled, *providers]; objects = [Path(row['object']['path']) for row in records]
    assert linked['objects'] == [row['object'] for row in records]
    for field in ('shared', 'bundle', 'gate_output', 'gate_workspace', 'gate_status'):
        assert identity(linked[field]['path']) == linked[field]
    assert Path(linked['bundle']['path']).read_bytes() == common.bundle([path.read_bytes() for path in objects])
    assert gate_header(Path(linked['gate_output']['path']).read_bytes()) == linked['provider_before_caller_order']
    assert json.loads(Path(linked['gate_status']['path']).read_bytes()) == dict(actual_return=0,
        output=linked['gate_output'], workspace=linked['gate_workspace'])
    assert text_binding(linked['shared']['path'], objects) == linked['binding']['text']
    assert linked['prelink_code'] == 0 and linked['same_sealed_bytes_admitted_and_linked']
    assert linked['binding']['complete_loaded_text_unchanged']
    return objects

def replay_gate(gate, linked, output, activity):
    output.mkdir(parents=True, exist_ok=False)
    payload = Path(linked['bundle']['path']).read_bytes()
    observed = gate_observe(gate, payload, output, activity)
    for field in ('gate_output', 'gate_workspace'):
        assert Path(observed[field]['path']).read_bytes() == Path(linked[field]['path']).read_bytes()
    return observed

def build(core, views, compiler_directory, output, activity):
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-ext2-dir-emit-batch-build.v1', status='BUILDING', output=str(output),
        actual_guest_executions=0, default_runtime_integrated=False, full_linux_acceptance='HOLD')
    try:
        report['contract'] = check_contract()
        report['sources'] = {str(p): identity(p) for p in source_paths()}
        report['toolchains'] = qualify(core, views, compiler_directory)
        report['host_tools'] = {name: identity(Path(shutil.which(name)).resolve()) for name in ('ld', 'nm')}
        report['python'] = dict(executable=identity(sys.executable), version=sys.version)
        for path in source_paths():
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(path.read_bytes())
        report['coordinator_compiled'] = compile_twice(Path(compiler_directory).resolve() / 'compiler-rebuilt-2',
            output / 'coordinator', SOURCE.read_bytes(), 'coordinator')
        compiler = Path(views).resolve() / 'compiler-rebuilt-2'
        for name, source, exported, parameters in linear.modules():
            if name == 'linear':
                compiled = linear.compile_twice(compiler, output / name, source.read_bytes(), name)
            else:
                compiled = snapshot.compile_twice(compiler, output / name, source.read_bytes(), name, exported)
            report[name + '_compiled'] = compiled
        gate_library, gate, report['gate'] = common.make_gate(Path(core).resolve(), output / 'gate')
        providers = [report[name + '_compiled'] for name, *_ in linear.modules()]
        library, function, report['linked'] = admit_link(gate, report['coordinator_compiled'], providers,
                                                       output / 'admission', activity)
        report['status'] = 'COMPILED'; verify_build(report)
        return report, dict(gate=(gate_library, gate), coordinator=(library, function))
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        write_json(output / 'build-report.json', report)

def verify_build(report):
    assert report['schema'] == 'heptakernel.native-ext2-dir-emit-batch-build.v1' and report['status'] == 'COMPILED'
    assert report['contract'] == check_contract()
    assert set(report['sources']) == set(map(str, source_paths()))
    output = Path(report['output'])
    for name, row in report['sources'].items():
        assert identity(name) == row
        assert (output / 'inputs' / Path(name).relative_to(ROOT)).read_bytes() == Path(name).read_bytes()
    tools = report['toolchains']
    assert qualify(tools['core_binary']['path'], Path(tools['views_binary']['path']).parent,
                   Path(tools['disjoint_binary']['path']).parent) == tools
    for row in [*report['host_tools'].values(), report['python']['executable']]:
        assert identity(row['path']) == row
    coordinator = report['coordinator_compiled']; verify_compiled(coordinator, SOURCE.read_bytes())
    assert coordinator['compiler'] == tools['disjoint_binary']
    providers = []
    for name, source, exported, parameters in linear.modules():
        compiled = report[name + '_compiled']
        linear.verify_compiled(compiled, source.read_bytes(), exported, parameters)
        assert compiled['compiler'] == tools['views_binary']; providers.append(compiled)
    verify_linked(report['linked'], coordinator, providers)
    assert report['gate']['source'] == identity(common.GATE_SOURCE)
    for field in ('object', 'shared'):
        assert identity(report['gate'][field]['path']) == report['gate'][field]

def compilation_counts(output):
    groups = {name: [] for name in ('coordinator', 'linear', 'snapshot', 'emitter', 'control', 'gate')}
    for path in sorted(Path(output).rglob('*.command.json')):
        relative = path.relative_to(output).parts; name = path.name.removesuffix('.command.json')
        if len(relative) == 3 and relative[0] == 'build' and relative[1] in ('coordinator', 'linear', 'snapshot', 'emitter') and name.startswith(relative[1] + '.compile-'):
            group = relative[1]
        elif relative == ('build', 'gate', 'gate.compile.command.json'):
            group = 'gate'
        elif len(relative) == 4 and relative[0] == 'controls' and relative[2] == 'objects' and name.startswith(relative[1] + '.compile-'):
            group = 'control'
        else:
            continue
        status_path = path.with_name(name + '.status.json')
        status = json.loads(status_path.read_bytes()) if status_path.is_file() else {}
        started = status.get('process_started'); assert started is None or type(started) is bool
        groups[group].append(dict(command=identity(path), status=identity(status_path) if status_path.is_file() else None,
                                 process_started=started, exit_code=status.get('exit_code')))
    result = dict(compilation_execution_records=groups)
    for name, rows in groups.items():
        result['actual_' + name + '_compilations'] = None if any(row['process_started'] is None for row in rows) else sum(row['process_started'] for row in rows)
    return result
