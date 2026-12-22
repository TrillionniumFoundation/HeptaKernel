#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real six-object build and whole-text binding for directory transactions."""
from __future__ import annotations
import ctypes as C
import json, struct, sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('directory transaction verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import ext2_dir_fd_owner_support as owner
common = owner.common
identity, sha, write_json = common.identity, common.sha, common.write_json
run_logged, elf, abi_records = common.run_logged, common.elf, common.abi_records
BufferStore = owner.BufferStore
SOURCE = ROOT / 'src/ext2_dir_owned_enumeration.hepta'
ABI = ROOT / 'compatibility/native-ext2-dir-owned-enumeration-abi.json'
AUTHOR = ROOT / 'tools/author_ext2_dir_owned_enumeration.py'
EXPORTS = ['native_ext2_dir_owned_probe', 'native_ext2_dir_owned_replay']
IMPORT = 'native_ext2_dir_fd_dispatch'

def source_paths():
    return sorted(set(owner.source_paths()) | {
        SOURCE, ABI, AUTHOR, Path(__file__).resolve(),
        ROOT / 'tests/ext2_dir_owned_enumeration_reference.py',
        ROOT / 'tests/test_ext2_dir_owned_enumeration.py'})

def source_inventory():
    return {str(path): identity(path) for path in source_paths()}

def assert_sources(inventory):
    assert source_inventory() == inventory, 'transaction input source changed'

def check_contract():
    import author_ext2_dir_owned_enumeration as author
    contract = json.loads(ABI.read_bytes())
    assert contract['schema'] == 'heptakernel.native-ext2-dir-owned-enumeration-abi.v1'
    assert contract['exports'] == EXPORTS and contract['profile'] == 'hepta.hia.program.disjoint.v1'
    assert contract['parameters'] == ['image:readbuf', 'owner:mutbuf', 'system:mutbuf']
    assert contract['parameter_codes'] == [6, 7, 7]
    assert (contract['result'], contract['effects'], contract['register_words'], contract['contract']) == (1, 14, 6, 1)
    assert contract['imports'] == [dict(name=IMPORT, parameters=[6, 7, 7], result=1,
        register_words=6, effects=14, contract=1, source_call_sites=1)]
    assert contract['full_linux_acceptance'] == 'HOLD'
    assert contract['default_runtime_integrated'] is False
    generated, authorship = author.author()
    assert generated == SOURCE.read_bytes()
    return dict(abi=identity(ABI), author=identity(AUTHOR), source=identity(SOURCE),
                authorship=authorship, original_owner_contract=owner.check_contract())

def check_object(path):
    parsed = elf(Path(path).read_bytes()); records = abi_records(path)
    assert len(records) == 3
    for record, kind, name in zip(records, [2, 2, 1], [*EXPORTS, IMPORT]):
        assert (record['kind'], record['name'], record['parameters']) == (kind, name, [6, 7, 7])
        assert (record['result'], record['effects'], record['register_words'], record['contract']) == (1, 14, 6, 1)
        assert parsed['records'][record['symbol']]['name'] == name
        assert record['calls'] == (0 if kind == 2 else 1)
    assert {name for name, row in parsed['symbols'].items()
            if row['info'] == 18 and row['section'] == 1} == set(EXPORTS)
    rel = parsed['sections']['.rela.text']['data']; assert len(rel) == records[-1]['calls'] * 24
    seen = set()
    for at in range(0, len(rel), 24):
        offset, info, addend = struct.unpack_from('<QQq', rel, at)
        assert info & 0xffffffff == 4 and addend == -4 and offset not in seen
        seen.add(offset)
        assert parsed['records'][info >> 32]['name'] == IMPORT
        assert parsed['sections']['.text']['data'][offset - 1:offset + 4] == b'\xe8\0\0\0\0'
    assert all(row['size'] == 0 for name, row in parsed['sections'].items()
               if name.startswith('.rel') and name != '.rela.text')
    return parsed, records

def compile_twice(compiler, output):
    output.mkdir(parents=True, exist_ok=False); source = SOURCE.read_bytes()
    (output / 'enumeration.hepta').write_bytes(source)
    raws = [run_logged(output, 'enumeration.compile-' + str(i), [compiler],
                       stdin=source, env={'PATH': ''}) for i in range(2)]
    assert raws[0] == raws[1] and raws[0].startswith(b'\x7fELF')
    obj = output / 'enumeration.o'; obj.write_bytes(raws[0])
    parsed, records = check_object(obj)
    return dict(source=identity(output / 'enumeration.hepta'), object=identity(obj),
        compiler=identity(compiler), exports=EXPORTS, identical_real_compilations=2, abi=records,
        commands=[identity(output / ('enumeration.compile-%d.command.json' % i)) for i in range(2)],
        statuses=[identity(output / ('enumeration.compile-%d.status.json' % i)) for i in range(2)],
        outputs=[identity(output / ('enumeration.compile-%d.stdout' % i)) for i in range(2)],
        text_bytes=len(parsed['sections']['.text']['data']), text_sha256=sha(parsed['sections']['.text']['data']))

def verify_compiled(compiled):
    owner.snapshot.verify_compiled(compiled, SOURCE.read_bytes())
    assert compiled['exports'] == EXPORTS
    check_object(compiled['object']['path'])

def text_binding(shared, objects):
    """Reconstruct every subject byte after declared rel32 resolution only."""
    assert len(objects) == 6
    final = elf(Path(shared).read_bytes()); text = final['sections']['.text']
    assert all(row['size'] == 0 for name, row in final['sections'].items() if name.startswith('.rel'))
    wanted = {*EXPORTS, *owner.EXPORTS, owner.coordinator.EXPORT,
              *(name for _, _, name, _ in owner.linear.modules())}
    assert {name for name, row in final['symbols'].items() if row['info'] == 18} == wanted
    bindings, intervals = [], []
    for index, path in enumerate(objects):
        raw = Path(path).read_bytes(); original = elf(raw)
        entries = sorted((name, row) for name, row in original['symbols'].items()
                         if row['info'] == 18 and row['section'] == 1)
        assert len(entries) == (2 if index == 0 else 3 if index == 1 else 1)
        name, entry = entries[0]; base = final['symbols'][name]['value'] - entry['value']
        for name, entry in entries:
            placed = final['symbols'][name]
            assert (placed['value'] - entry['value'], placed['size']) == (base, entry['size'])
        expected = bytearray(original['sections']['.text']['data'])
        assert all(row['size'] == 0 for name, row in original['sections'].items()
                   if name.startswith('.rel') and name != '.rela.text')
        rel = original['sections']['.rela.text']['data']; assert len(rel) % 24 == 0
        relocations, seen = [], set()
        for at in range(0, len(rel), 24):
            offset, info, addend = struct.unpack_from('<QQq', rel, at)
            symbol = original['records'][info >> 32]['name']
            assert symbol in wanted and info & 0xffffffff == 4 and addend == -4
            assert 1 <= offset and offset + 4 <= len(expected) and offset not in seen
            seen.add(offset); assert expected[offset - 1:offset + 4] == b'\xe8\0\0\0\0'
            displacement = final['symbols'][symbol]['value'] + addend - (base + offset)
            assert -(1 << 31) <= displacement < 1 << 31
            struct.pack_into('<i', expected, offset, displacement)
            relocations.append(dict(offset=offset, symbol=symbol, displacement=displacement))
        expected_calls = (abi_records(path)[-1]['calls'] if index == 0 else 2 if index == 1 else 3 if index == 2 else 0)
        assert len(relocations) == expected_calls
        start, stop = base - text['address'], base - text['address'] + len(expected)
        assert 0 <= start <= stop <= text['size'] and text['data'][start:stop] == bytes(expected)
        assert all(stop <= left or right <= start for left, right in intervals)
        intervals.append((start, stop))
        bindings.append(dict(exports=[name for name, _ in entries], object_sha256=sha(raw),
            original_text_sha256=sha(original['sections']['.text']['data']), linked_text_sha256=sha(bytes(expected)),
            text_bytes=len(expected), linked_text_offset=start, only_declared_rel32_changed=True, relocations=relocations))
    assert {name for row in bindings for name in row['exports']} == wanted
    return dict(complete_object_text_bound=True, shared_sha256=sha(Path(shared).read_bytes()),
                final_text_bytes=text['size'], final_text_sha256=sha(text['data']), objects=bindings)

def load_bundle(shared, objects):
    binding = text_binding(shared, objects)
    final = elf(Path(shared).read_bytes()); text = final['sections']['.text']
    library = C.CDLL(str(Path(shared).resolve())); functions = {}; bases = set()
    for name in [*EXPORTS, *owner.EXPORTS]:
        function = getattr(library, name)
        function.argtypes = [C.c_void_p, C.c_uint64] * 3; function.restype = C.c_uint64
        functions[name] = function
        bases.add(C.cast(function, C.c_void_p).value - final['symbols'][name]['value'])
    assert len(bases) == 1; base = bases.pop()
    for name, row in final['symbols'].items():
        if row['info'] == 18:
            assert C.cast(getattr(library, name), C.c_void_p).value == base + row['value']
    def verify_loaded():
        assert C.string_at(base + text['address'], text['size']) == text['data']
    verify_loaded()
    return library, functions, verify_loaded, dict(text=binding, all_loaded_entries_bound=True,
                                                 complete_loaded_text_unchanged=True)

def gate_header(raw, records):
    assert len(raw) == 256 and raw[:8] == b'HIALVO01'
    abis = sum(len(row['abi']) for row in records)
    calls = sum(record['calls'] for row in records for record in row['abi'] if record['kind'] == 1)
    assert struct.unpack_from('<3Q', raw, 8) == (6, abis, calls)
    order = list(struct.unpack_from('<6Q', raw, 32)); assert sorted(order) == list(range(6))
    assert order.index(1) < order.index(0)
    assert order.index(2) < order.index(1) and order.index(3) < order.index(1)
    assert all(order.index(index) < order.index(2) for index in (3, 4, 5))
    assert raw[80:] == bytes(176)
    return order

def admit_link(gate, records, output, activity):
    output.mkdir(parents=True, exist_ok=False); paths = [Path(row['object']['path']) for row in records]
    with common.sealed_objects(paths, [row['object']['sha256'] for row in records]) as sealed:
        payload = common.bundle(sealed['payloads']); (output / 'bundle.bin').write_bytes(payload)
        activity['native_gate_call_attempts'] += 1
        code, result, workspace, memory = common.gate_call_guarded(gate, payload)
        activity['actual_native_gate_calls'] += 1
        (output / 'gate-output.bin').write_bytes(result); (output / 'gate-workspace.bin').write_bytes(workspace)
        write_json(output / 'gate-status.json', dict(actual_return=code)); assert code == 0
        order = gate_header(result, records); shared = output / 'directory-owned-enumeration.so'
        run_logged(output, 'link', ['ld', '-shared', '--no-undefined', '-Bsymbolic', '-z', 'noexecstack',
                   '-o', shared, *sealed['paths']], pass_fds=sealed['descriptors'])
        common.verify_originals(paths, sealed['payloads'])
    assert not run_logged(output, 'nm-shared', ['nm', '-u', shared]).strip()
    library, functions, verify_loaded, binding = load_bundle(shared, paths)
    return (library, functions, verify_loaded), dict(shared=identity(shared), binding=binding,
        bundle=identity(output / 'bundle.bin'), objects=[row['object'] for row in records], admitted_objects=6,
        admitted_abi_records=sum(len(row['abi']) for row in records),
        admitted_external_calls=sum(record['calls'] for row in records for record in row['abi'] if record['kind'] == 1),
        prelink_code=code, native_gate_memory=memory, provider_before_caller_order=order,
        same_sealed_bytes_admitted_and_linked=True, gate_output=identity(output / 'gate-output.bin'),
        gate_workspace=identity(output / 'gate-workspace.bin'), gate_status=identity(output / 'gate-status.json'))

def build(core, views, disjoint, output, activity):
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-ext2-dir-owned-enumeration-build.v1', status='BUILDING',
                  output=str(output), actual_guest_executions=0, default_runtime_integrated=False,
                  full_linux_acceptance='HOLD')
    try:
        report['contract'] = check_contract(); report['sources'] = source_inventory()
        for path in source_paths():
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(path.read_bytes())
        previous, handles = owner.build(core, views, disjoint, output / 'providers', activity)
        report['provider_build'] = identity(output / 'providers/build-report.json')
        report['enumeration_compiled'] = compile_twice(Path(disjoint).resolve() / 'compiler-rebuilt-2', output / 'enumeration')
        records = [report['enumeration_compiled'], previous['owner_compiled'],
                   *[previous[name + '_compiled'] for name in owner.PROVIDERS]]
        subject, report['linked'] = admit_link(handles['gate'][1], records, output / 'admission', activity)
        report['status'] = 'COMPILED'; verify_build(report)
        return report, subject, handles
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        write_json(output / 'build-report.json', report)

def verify_build(report):
    assert report['schema'] == 'heptakernel.native-ext2-dir-owned-enumeration-build.v1'
    assert report['status'] == 'COMPILED' and report['contract'] == check_contract(); assert_sources(report['sources'])
    for name in report['sources']:
        assert (Path(report['output']) / 'inputs' / Path(name).relative_to(ROOT)).read_bytes() == Path(name).read_bytes()
    assert identity(report['provider_build']['path']) == report['provider_build']
    previous = json.loads(Path(report['provider_build']['path']).read_bytes())
    owner.verify_build(previous); verify_compiled(report['enumeration_compiled'])
    assert report['enumeration_compiled']['compiler'] == previous['toolchains']['disjoint_binary']
    records = [report['enumeration_compiled'], previous['owner_compiled'],
               *[previous[name + '_compiled'] for name in owner.PROVIDERS]]
    linked = report['linked']; paths = [Path(row['object']['path']) for row in records]
    assert linked['objects'] == [row['object'] for row in records]
    for field in ('shared', 'bundle', 'gate_output', 'gate_workspace', 'gate_status'):
        assert identity(linked[field]['path']) == linked[field]
    assert Path(linked['bundle']['path']).read_bytes() == common.bundle([path.read_bytes() for path in paths])
    assert gate_header(Path(linked['gate_output']['path']).read_bytes(), records) == linked['provider_before_caller_order']
    assert json.loads(Path(linked['gate_status']['path']).read_bytes()) == {'actual_return': 0}
    assert text_binding(linked['shared']['path'], paths) == linked['binding']['text']
    assert linked['same_sealed_bytes_admitted_and_linked'] and linked['prelink_code'] == 0 and linked['admitted_objects'] == 6
    assert linked['admitted_abi_records'] == sum(len(row['abi']) for row in records)
    assert linked['admitted_external_calls'] == sum(record['calls'] for row in records for record in row['abi'] if record['kind'] == 1)
    return paths
