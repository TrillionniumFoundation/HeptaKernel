#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify saved shared-provider builds and reject unexecuted receipt changes."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start runtime tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_import_start_runtime_build_support as support


def run(native_report, output, *, linked=None, image=None):
    native_report, output = Path(native_report).resolve(), Path(output).resolve()
    assert (linked is None) == (image is None)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-import-start-runtime-build-controls.v1', status='FAIL',
        runtime_qualified=False, native_executions=0, guest_executions=0, changed_image_executions=0,
        full_runtime_transport_qualified=False, full_runtime_stack_qualified=False, full_linux_acceptance='HOLD')
    try:
        receipt = support.identity(native_report)
        built = support.verify_build(native_report)
        original = support.read_preserved_runtime(built)
        before = {path: support.identity(path) for path in built['object_paths']}
        controls = []

        def reject(name, operation):
            try:
                operation()
            except AssertionError as error:
                controls.append(dict(name=name, status='REJECT', executed=False, reason=str(error)))
            else:
                raise AssertionError(('changed import-start receipt accepted', name))

        def prefix_change(name, mutate):
            changed = copy.deepcopy(built)
            mutate(changed)
            reject(name, lambda: support.require_prefix(original, changed))

        prefix_change('prefix-order', lambda row: row['object_paths'].__setitem__(slice(24, 26), row['object_paths'][24:26][::-1]))
        prefix_change('prefix-object-digest', lambda row: row['object_sha256'].__setitem__(96, '0' * 64))
        prefix_change('appended-caller-digest', lambda row: row['object_sha256'].__setitem__(101, '0' * 64))
        prefix_change('wrong-total-count', lambda row: row.__setitem__('linked_object_count', 101))
        prefix_change('missing-prefix-object', lambda row: row['object_paths'].pop(50))
        prefix_change('duplicate-provider-path', lambda row: row['object_paths'].__setitem__(100, row['object_paths'][96]))
        prefix_change('replacement-prepare-row', lambda row: row['import_start']['providers'][support.PREPARE].__setitem__('source_sha256', '0' * 64))
        prefix_change('replacement-importer-row', lambda row: row['import_start']['providers'][support.IMPORT].__setitem__('source_sha256', '0' * 64))
        # A second file containing identical provider bytes must not become a
        # second actual export owner in the predecessor inventory.
        copied = output / 'duplicate-importer.o'
        provider = support.read_importer_origin(original)['ordinary']['importer']
        copied.write_bytes(Path(provider['path']).read_bytes())
        changed = copy.deepcopy(original)
        changed['object_paths'][100] = str(copied)
        changed['object_sha256'][100] = provider['object_sha256']
        reject('duplicate-actual-export-owner', lambda: support.export_matches(changed, support.IMPORT))
        part, caller = built['import_start'], built['import_start']['caller']
        raw = Path(caller['path']).read_bytes()
        parsed = support.object_elf(raw)
        relocation, text = parsed['sections']['.rela.text'], parsed['sections']['.text']
        first_offset, first_info, _ = struct.unpack_from('<QQq', relocation['data'])

        def object_change(name, mutate):
            payload = bytearray(raw)
            mutate(payload)
            path = output / (name + '.o')
            path.write_bytes(payload)
            changed = copy.deepcopy(caller)
            changed.update(path=str(path), object_sha256=support.sha(payload))
            reject(name, lambda: support.import_start_object(changed))

        object_change('wrong-relocation-addend', lambda payload: struct.pack_into('<q', payload, relocation['offset'] + 16, 0))
        object_change('wrong-relocation-kind', lambda payload: struct.pack_into('<Q', payload, relocation['offset'] + 8, (first_info & ~0xffffffff) | 1))
        object_change('wrong-call-opcode', lambda payload: payload.__setitem__(text['offset'] + first_offset - 1, 0x90))
        object_change('same-provider-twice', lambda payload: struct.pack_into('<Q', payload, relocation['offset'] + 24 + 8, first_info))
        wrong_abi = copy.deepcopy(caller)
        wrong_abi['abi'][1]['parameters'] = [6]
        reject('wrong-prepare-abi', lambda: support.import_start_object(wrong_abi))
        for field, value in (('objects', 4), ('records', 4), ('relocations', 1), ('object_capacity', 25)):
            graph = copy.deepcopy(part['graph'])
            graph['prelink'][field] = value
            reject('wrong-gate-' + field, lambda graph=graph: support.component.verify_gate(graph, part['gate_files'], (3, 5, 2)))
        linked_receipts, proof = {}, None
        if linked is not None:
            linked, image = Path(linked).resolve(), Path(image).resolve()
            linked_receipts = {'linked': support.identity(linked), 'image': support.identity(image)}
            proof = support.linked_binding(built, linked, image)
            support.write_json(output / 'linked-binding.json', proof)
            final = support.image_elf(linked.read_bytes())
            metadata = final['sections']['.hia.abi']

            def metadata_change(name, mutate):
                changed = copy.deepcopy(final)
                mutate(changed['sections']['.hia.abi'])
                reject(name, lambda: support.complete_ordinary_metadata(built, changed))

            metadata_change('changed-original-ABI-byte', lambda row: row.__setitem__('data', bytes([row['data'][0] ^ 1]) + row['data'][1:]))
            metadata_change('changed-appended-ABI-byte', lambda row: row.__setitem__('data', row['data'][:-1] + bytes([row['data'][-1] ^ 1])))
            metadata_change('truncated-ABI-tail', lambda row: row.update(data=row['data'][:-8], size=row['size'] - 8))
            metadata_change('additional-ABI-tail', lambda row: row.update(data=row['data'] + bytes(8), size=row['size'] + 8))
            metadata_change('wrong-ABI-alignment', lambda row: row.__setitem__('alignment', 16))
            reject('legacy-101-tail-constraint-still-active', lambda: support.base.callback_dispatch_graph_text_binding(original, final))
            rows = {support.EXPORT: caller, **part['providers']}
            graph = proof['import_start_graph_native_text']
            changed = copy.deepcopy(final)
            loaded = changed['sections']['.text']
            at = graph[support.EXPORT]['text_base'] - loaded['address']
            payload = bytearray(loaded['data'])
            payload[at] ^= 1
            loaded['data'] = bytes(payload)
            reject('changed-linked-caller-text', lambda: support.graph_text_binding(built, changed, rows,
                support.component.CALL_TARGETS, support.component.RELOCATION_TARGETS,
                {support.EXPORT: 3, support.PREPARE: 1, support.IMPORT: 1}))
            assert support.identity(linked) == linked_receipts['linked'] and support.identity(image) == linked_receipts['image']
            assert metadata['size'] == proof['import_start_complete_ordinary_metadata']['metadata_bytes']
        assert len(controls) == (25 if linked is not None else 18)
        assert len({row['name'] for row in controls}) == len(controls)
        assert support.identity(native_report) == receipt
        assert {path: support.identity(path) for path in built['object_paths']} == before
        sources = {str(path.relative_to(ROOT)): support.identity(path) for path in support.own_source_paths()}
        report.update(status='PASS', native_report=receipt, source_inputs=sources,
            predecessor_report=built['preserved_callback_dispatch_runtime_report'],
            original_objects_preserved=101, appended_objects=1, total_native_objects=102,
            original_provider_indices=support.PROVIDER_INDICES, original_provider_object_paths_shared=True,
            provider_object_compiles=0, existing_caller_object_compiles=2, existing_ordinary_gate_calls=1,
            controls=controls, rejected_controls=len(controls), original_objects_unchanged=True,
            linked_images=linked_receipts, complete_native_link_binding_qualified=linked is not None,
            ordinary_metadata_bytes=proof['import_start_complete_ordinary_metadata']['metadata_bytes'] if proof else None,
            legacy_callback_checker_tail_constraint_retained=linked is not None)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        support.write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--linked', type=Path)
    parser.add_argument('--image', type=Path)
    args = parser.parse_args()
    report = run(args.native_report, args.output, linked=args.linked, image=args.image)
    print(json.dumps({name: report[name] for name in ('status', 'rejected_controls',
        'complete_native_link_binding_qualified', 'native_executions', 'guest_executions',
        'changed_image_executions', 'full_linux_acceptance')}, sort_keys=True))


if __name__ == '__main__':
    main()
