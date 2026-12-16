#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Admit and link immutable mixed TLS objects without executing their code."""
from __future__ import annotations
from contextlib import contextmanager
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS object binding requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
from hia_link_scalar_support import elf, load_gate as native_gate, gate_call, sha
from hia_object_snapshot import sealed_objects, verify_originals

SOURCE = ROOT / 'src/hia_tls_prelink.hepta'
LOCK = ROOT / 'compatibility/hia-tls-prelink-lock.json'
SECTIONS = ('.hia.abi', '.hia.kbuf', '.hia.ktls', '.hia.tcabi')


def bundle(raws):
    offset = 16 + 16 * len(raws)
    table = bytearray(b'HIATLS01' + struct.pack('<Q', len(raws)))
    for raw in raws:
        table.extend(struct.pack('<QQ', offset, len(raw)))
        offset += len(raw)
    return bytes(table) + b''.join(raws)


def load_gate(directory, compiler):
    lock = json.loads(LOCK.read_bytes())
    assert lock['schema'] == 'heptakernel.hia-tls-prelink-lock.v1'
    assert lock['object_capacity'] == 24 and lock['abi_record_capacity'] == 1024
    assert sha(SOURCE.read_bytes()) == lock['source_sha256']
    assert sha(Path(compiler).read_bytes()) == lock['compiler_sha256']
    library, gate, receipt = native_gate(Path(directory), SOURCE, Path(compiler))
    assert receipt['object_sha256'] == lock['object_sha256']
    assert receipt['loaded_complete_text_sha256'] == lock['text_sha256']
    receipt['lock_sha256'] = sha(LOCK.read_bytes())
    return library, gate, receipt


def inspect_order(raws, output):
    """Independently check the symbol graph after native object admission."""
    assert output[:8] == b'HIATLO01'
    count, expected_records, expected_calls = struct.unpack_from('<3Q', output, 8)
    assert count == len(raws)
    order = list(struct.unpack_from('<' + 'Q' * count, output, 32))
    assert sorted(order) == list(range(count))
    assert output[32 + 8 * count:] == bytes(224 - 8 * count)
    exports, imports, records, calls, profiles = {}, [], 0, 0, []
    for index, raw in enumerate(raws):
        parsed = elf(raw)
        sections = [name for name in SECTIONS if name in parsed['sections']]
        assert len(sections) == 1
        profiles.append(sections[0])
        data = parsed['sections'][sections[0]]['data']
        entries = struct.unpack_from('<Q', data, 16)[0]
        records += entries
        calls += parsed['sections']['.rela.text']['size'] // 24
        for entry in range(entries):
            at = 32 + 320 * entry
            kind, size = struct.unpack_from('<QQ', data, at)
            name = data[at + 168:at + 168 + size].decode()
            if kind == 2:
                assert name not in exports
                exports[name] = index
            else:
                assert kind == 1
                imports.append((index, name))
    assert (records, calls) == (expected_records, expected_calls)
    positions = {index: position for position, index in enumerate(order)}
    for caller, name in imports:
        assert positions[exports[name]] < positions[caller]
    return dict(objects=count, records=records, calls=calls, order=order,
                profiles=profiles, resolved_imports=len(imports), all_providers_precede_callers=True)


@contextmanager
def admitted_objects(directory, paths, expected_sha256, compiler):
    """Yield the sealed objects actually inspected by the native gate."""
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=False)
    paths = [Path(path).resolve() for path in paths]
    library, gate, receipt = load_gate(directory, compiler)
    with sealed_objects(paths, expected_sha256) as sealed:
        raw = bundle(sealed['payloads'])
        (directory / 'objects.bundle').write_bytes(raw)
        code, output, workspace = gate_call(gate, raw)
        (directory / 'gate-output.bin').write_bytes(output)
        (directory / 'gate-workspace.bin').write_bytes(workspace)
        if code:
            raise ValueError(f'TLS native prelink refused object graph: status {code}')
        inventory = inspect_order(sealed['payloads'], output)
        order = inventory['order']
        yield dict(paths=[sealed['paths'][i] for i in order],
                   payloads=[sealed['payloads'][i] for i in order],
                   descriptors=sealed['descriptors'], originals=paths,
                   original_payloads=sealed['payloads'], gate=receipt,
                   inventory=inventory, seals=sealed['seals'])
        verify_originals(paths, sealed['payloads'])


def linked_binding(raws, linked):
    """Bind all original text, declared relocations and complete metadata."""
    linked = Path(linked).read_bytes() if not isinstance(linked, bytes) else linked
    final = elf(linked)
    assert struct.unpack_from('<HHI', linked, 16) == (2, 62, 1)
    assert not any(row['size'] for row in final['sections'].values() if row['type'] in (4, 9))
    assert not any(row['name'] and row['section'] == 0 for row in final['records'])
    text = final['sections']['.text']
    metadata = {name: b'' for name in SECTIONS}
    bindings, spans, expected_exports = [], [], set()
    for raw in raws:
        original = elf(raw)
        for name in SECTIONS:
            if name in original['sections']:
                metadata[name] += original['sections'][name]['data']
        exports = {name: row for name, row in original['symbols'].items()
                   if row['section'] == 1 and row['info'] == 18}
        assert exports and not expected_exports.intersection(exports)
        expected_exports.update(exports)
        bases = set()
        for name, row in exports.items():
            target = final['symbols'][name]
            assert (target['info'], target['other'], target['section'], target['size']) == (
                18, 0, text['index'], row['size'])
            bases.add(target['value'] - row['value'])
        assert len(bases) == 1
        base = bases.pop()
        expected = bytearray(original['sections']['.text']['data'])
        relocations = []
        rel = original['sections']['.rela.text']['data']
        for at in range(0, len(rel), 24):
            offset, info, addend = struct.unpack_from('<QQq', rel, at)
            assert info & 0xffffffff == 4 and addend == -4
            symbol = original['records'][info >> 32]
            assert symbol['section'] == 0
            target = final['symbols'][symbol['name']]['value']
            displacement = target - 4 - (base + offset)
            assert -(1 << 31) <= displacement < 1 << 31
            assert expected[offset - 1] == 0xe8 and expected[offset:offset + 4] == bytes(4)
            struct.pack_into('<i', expected, offset, displacement)
            relocations.append(dict(offset=offset, target=symbol['name'], address=target))
        start = base - text['address']
        assert start >= 0 and text['data'][start:start + len(expected)] == expected
        spans.append((start, start + len(expected)))
        bindings.append(dict(object_sha256=sha(raw), text_bytes=len(expected), base=base,
                             linked_text_sha256=sha(expected), relocations=relocations))
    ordered = sorted(spans)
    assert all(left[1] <= right[0] for left, right in zip(ordered, ordered[1:]))
    assert {name for name, row in final['symbols'].items() if row['info'] == 18} == expected_exports
    for name, data in metadata.items():
        if data:
            assert final['sections'][name]['data'] == data
            assert final['sections'][name]['flags'] == 0
        else:
            assert name not in final['sections']
    return dict(linked_sha256=sha(linked), bindings=bindings,
                metadata_sha256={name: sha(data) for name, data in metadata.items() if data},
                all_metadata_preserved=True, all_original_text_bound=True,
                only_declared_rel32_fields_changed=True, host_subject_calls=0)


def link_graph(directory, paths, expected_sha256, compiler, entry):
    """Create a statically linked graph without executing its entry point."""
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=False)
    linked = directory / 'graph.elf'
    linker = shutil.which('ld')
    assert linker
    with admitted_objects(directory / 'admission', paths, expected_sha256, compiler) as admitted:
        exported = {name for raw in admitted['payloads'] for name, row in elf(raw)['symbols'].items()
                    if row['section'] == 1 and row['info'] == 18}
        assert entry in exported
        command = [linker, '-nostdlib', '--no-undefined', '-z', 'noexecstack',
                   '-e', entry, '-Ttext=0x100000', '-o', str(linked), *map(str, admitted['paths'])]
        run = subprocess.run(command, pass_fds=admitted['descriptors'], capture_output=True, timeout=60)
        (directory / 'link.stdout').write_bytes(run.stdout)
        (directory / 'link.stderr').write_bytes(run.stderr)
        assert run.returncode == 0, run.stderr.decode(errors='replace')
        binding = linked_binding(admitted['payloads'], linked)
        raw = linked.read_bytes()
        assert struct.unpack_from('<Q', raw, 24)[0] == elf(raw)['symbols'][entry]['value']
        report = dict(schema='heptakernel.hia-tls-mixed-link.v1', status='PASS',
                      gate=admitted['gate'], graph=admitted['inventory'], binding=binding,
                      seal_mask=admitted['seals'], host_subject_calls=0,
                      runtime_qualified=False, full_linux_acceptance='HOLD')
    (directory / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report
