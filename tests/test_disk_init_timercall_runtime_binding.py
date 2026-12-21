#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise runtime timercall binding using actual objects and copied evidence.

This test never compiles, loads or executes native code. It checks both parsed
image classes, then requires rejection of altered metadata, symbols, complete
text, input inventories and separately retained object copies.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Runtime timercall binding tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_timercall_runtime_binding as binding

SCHEMA = 'heptakernel.disk-init-timercall-runtime-binding-test.v1'
sha = lambda raw: hashlib.sha256(raw).hexdigest()
REFUSALS = (AssertionError, KeyError, ValueError, IndexError, struct.error)


def source_paths():
    return {Path(__file__).resolve(), *binding.source_paths()}


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def _json(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')


def _reject(name, operation):
    try:
        operation()
    except REFUSALS as error:
        return dict(name=name, rejected=True, rejection=type(error).__name__,
                    detail=str(error))
    raise AssertionError(('altered evidence accepted', name))


def _final_controls(final, proof):
    """Independent byte/field changes to the parsed final image only."""
    rows = []
    section_name = binding.SECTION

    def altered(name, change):
        candidate = copy.deepcopy(final)
        change(candidate)
        rows.append((name, candidate))

    def field(section, key, value):
        return lambda candidate: candidate['sections'][section].__setitem__(key, value)

    for flags in (1, 2, 4):
        altered('metadata-flags-' + str(flags), field(section_name, 'flags', flags))
    altered('metadata-type', field(section_name, 'type', 8))
    altered('metadata-alignment', field(section_name, 'alignment', 16))
    for name, offset in (('magic', 0), ('version', 8), ('record-count', 16),
                         ('record-stride', 24), ('first-record', 32),
                         ('last-record-byte', binding.METADATA_BYTES - 1)):
        raw = bytearray(final['sections'][section_name]['data'])
        raw[offset] ^= 1
        altered('metadata-' + name, field(section_name, 'data', bytes(raw)))
    altered('metadata-size', field(section_name, 'size', binding.METADATA_BYTES + 8))

    def resize_metadata(candidate, raw):
        candidate['sections'][section_name].update(data=raw, size=len(raw))

    old_metadata = final['sections'][section_name]['data']
    altered('metadata-extra-block', lambda candidate: resize_metadata(
        candidate, old_metadata + old_metadata))
    altered('metadata-truncated', lambda candidate: resize_metadata(
        candidate, old_metadata[:-8]))
    altered('metadata-absent', lambda candidate: candidate['sections'].pop(section_name))
    altered('text-size', field('.text', 'size', final['sections']['.text']['size'] - 1))
    altered('text-flags', field('.text', 'flags', 2))
    altered('unsupported-image-class', lambda candidate: candidate.__setitem__('bits', 16))

    for role, name in (('caller', binding.EXPORT), ('provider', binding.TIMER)):
        symbol = final['symbols'][name]
        for key, value in (('info', 34), ('other', 1), ('size', symbol['size'] + 1),
                           ('section', 0), ('value', symbol['value'] + 1)):
            def change(candidate, name=name, key=key, value=value):
                candidate['symbols'][name][key] = value
            altered(role + '-symbol-' + key, change)
        altered(role + '-symbol-absent',
                lambda candidate, name=name: candidate['symbols'].pop(name))

    text = final['sections']['.text']
    caller = binding.caller_binding(proof)
    provider = binding.provider_binding(proof)
    call_offset = caller['relocations'][0]['offset']
    for name, address in (
            ('caller-original-text', caller['text_base']),
            ('caller-call-displacement', caller['text_base'] + call_offset),
            ('provider-complete-text-tail', provider['text_base'] + provider['text_bytes'] - 1)):
        offset = address - text['address']
        assert 0 <= offset < len(text['data'])
        raw = bytearray(text['data'])
        raw[offset] ^= 1
        altered(name, field('.text', 'data', bytes(raw)))
    assert len(rows) == len({name for name, _ in rows}) == 33
    return rows


def _input_controls(inputs):
    rows = []

    def altered(name, change):
        candidate = copy.deepcopy(inputs)
        change(candidate)
        rows.append((name, candidate))

    altered('unknown-input-field', lambda row: row.__setitem__('unbound', True))
    altered('wrong-input-schema', lambda row: row.__setitem__('schema', 'wrong'))
    altered('wrong-prefix-count', lambda row: row.__setitem__('base_native_object_count', 97))
    altered('wrong-added-count', lambda row: row.__setitem__('new_native_object_count', 2))
    altered('caller-index', lambda row: row['caller'].__setitem__('object_index', 97))
    altered('provider-index', lambda row: row['provider'].__setitem__('object_index', 98))
    altered('caller-extra-field', lambda row: row['caller'].__setitem__('unbound', True))
    altered('provider-export', lambda row: row['provider'].__setitem__('export', 'wrong'))
    altered('provider-effect', lambda row: row['provider'].__setitem__('effects', 14))
    altered('provider-profile', lambda row: row['provider'].__setitem__('profile', 'ordinary'))
    altered('caller-signature', lambda row: row['caller']['exports'][binding.EXPORT][0].pop())
    altered('import-signature', lambda row: row['caller']['imports'][binding.TIMER][0].pop())
    altered('import-call-count', lambda row: row['caller']['imports'][binding.TIMER].__setitem__(3, 2))
    altered('caller-identity', lambda row: row['caller'].__setitem__('object_sha256', '0' * 64))
    altered('provider-outside-prefix', lambda row: row.__setitem__('provider', dict(row['caller'])))

    def missing(row):
        row['object_paths'].pop()
        row['object_sha256'].pop()

    def extra(row):
        row['object_paths'].append(row['object_paths'][0])
        row['object_sha256'].append(row['object_sha256'][0])

    def duplicate(row):
        row['object_paths'][1] = row['object_paths'][0]
        row['object_sha256'][1] = row['object_sha256'][0]

    def moved(row):
        for field in ('object_paths', 'object_sha256'):
            row[field][0], row[field][98] = row[field][98], row[field][0]

    altered('missing-inventory-object', missing)
    altered('extra-inventory-object', extra)
    altered('duplicate-inventory-path', duplicate)
    altered('caller-moved-into-prefix', moved)
    assert len(rows) == len({name for name, _ in rows}) == 19
    return rows


def _object_controls(inputs, directory):
    """Change only new copies; retain refreshed and deliberately stale hashes."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    caller_index = binding.CALLER_INDEX
    provider_index = inputs['provider']['object_index']
    other_index = next(index for index in range(binding.BASE_OBJECTS)
                       if index != provider_index)
    caller_raw = Path(inputs['caller']['path']).read_bytes()
    provider_raw = Path(inputs['provider']['path']).read_bytes()
    caller_object = binding.contract.elf(caller_raw)
    provider_object = binding.contract.elf(provider_raw)
    rows = []

    def replaced(name, index, raw, *, stale=False):
        path = (directory / (name + '.o')).resolve()
        with path.open('xb') as stream:
            stream.write(raw)
        paths = list(inputs['object_paths'])
        hashes = list(inputs['object_sha256'])
        paths[index] = str(path)
        if not stale:
            hashes[index] = sha(raw)
        caller, provider = dict(inputs['caller']), dict(inputs['provider'])
        if index == caller_index:
            caller.update(path=paths[index], object_sha256=hashes[index])
        if index == provider_index:
            provider.update(path=paths[index], object_sha256=hashes[index])
        candidate = binding.make_inputs(paths, hashes, caller, provider)
        _json(directory / (name + '.json'), candidate)
        rows.append((name, candidate, identity(path)))

    # A trailing inert byte changes the identity while retaining every parsed
    # section, allowing the contributor/definition checks themselves to run.
    replaced('unaccounted-timercall-contributor', other_index, caller_raw + b'\0')
    replaced('duplicate-existing-provider-export', other_index, provider_raw + b'\0')
    other_raw = Path(inputs['object_paths'][other_index]).read_bytes()
    replaced('stale-object-identity', other_index, other_raw + b'\0', stale=True)

    raw = bytearray(caller_raw)
    metadata = caller_object['sections'][binding.SECTION]
    raw[metadata['offset']] ^= 1
    replaced('caller-metadata-refreshed-hash', caller_index, bytes(raw))

    raw = bytearray(caller_raw)
    names = caller_object['sections']['.shstrtab']
    old, new = b'.hia.tabi\0', b'.hia.xabi\0'
    assert names['data'].count(old) == 1 and len(old) == len(new)
    at = names['offset'] + names['data'].index(old)
    raw[at:at + len(old)] = new
    replaced('caller-metadata-section-absent', caller_index, bytes(raw))

    raw = bytearray(caller_raw)
    text = caller_object['sections']['.text']
    raw[text['offset'] + text['size'] - 1] ^= 1
    replaced('caller-text-refreshed-hash', caller_index, bytes(raw))

    raw = bytearray(provider_raw)
    text = provider_object['sections']['.text']
    raw[text['offset'] + text['size'] - 1] ^= 1
    replaced('provider-text-refreshed-hash', provider_index, bytes(raw))

    wrong_provider = dict(path=inputs['object_paths'][other_index],
                          object_sha256=inputs['object_sha256'][other_index])
    candidate = binding.make_inputs(inputs['object_paths'], inputs['object_sha256'],
                                     inputs['caller'], wrong_provider)
    _json(directory / 'wrong-existing-provider.json', candidate)
    rows.append(('wrong-existing-provider', candidate, None))
    assert len(rows) == len({name for name, _, _ in rows}) == 8
    return rows


def _comparable(proof):
    return {key: value for key, value in proof.items() if key != 'validated_image_bits'}


def run(inputs, final64, final32, output=None):
    """Run structural checks only; optional output must be a fresh directory."""
    output = None if output is None else Path(output).resolve()
    if output is not None:
        output.mkdir(parents=True, exist_ok=False)
    sources = {str(path): identity(path) for path in sorted(source_paths())}
    frozen_inputs = copy.deepcopy(inputs)
    frozen_images = [copy.deepcopy(final64), copy.deepcopy(final32)]
    report = dict(schema=SCHEMA, status='FAIL', source_inputs=sources,
        subject_calls=0, native_libraries_loaded=0, compilations=0,
        guest_executions=0, privileged_host_executions=0,
        runtime_qualified=False, full_linux_acceptance='HOLD')
    temporary = None
    try:
        assert final64['bits'] == 64 and final32['bits'] == 32
        binding.validate_inputs(inputs)
        proof64 = binding.bind_image(inputs, final64)
        proof32 = binding.bind_image(inputs, final32)
        assert _comparable(proof64) == _comparable(proof32)
        for proof in (proof64, proof32):
            assert (proof['object_inventory_count'], proof['contributing_objects'],
                    proof['metadata_bytes'], proof['metadata_records'],
                    proof['external_call_sites']) == (99, 1, 672, 2, 1)
            assert proof['metadata_blocks'][0]['object_index'] == 98
            assert set(binding.caller_binding(proof)) == set(binding.NATIVE_FIELDS)
            assert set(binding.provider_binding(proof)) == set(binding.NATIVE_FIELDS)
        controls = []
        for final, proof in ((final64, proof64), (final32, proof32)):
            for name, candidate in _final_controls(final, proof):
                controls.append(_reject('elf' + str(final['bits']) + '-' + name,
                    lambda candidate=candidate: binding.bind_image(inputs, candidate)))
        for name, candidate in _input_controls(inputs):
            controls.append(_reject(name,
                lambda candidate=candidate: binding.bind_image(candidate, final64)))
        if output is None:
            temporary = tempfile.TemporaryDirectory(prefix='timercall-binding-controls-')
            controls_root = Path(temporary.name) / 'objects'
        else:
            controls_root = output / 'objects'
            _json(output / 'input-inventory.json', inputs)
        copied = []
        for name, candidate, artifact in _object_controls(inputs, controls_root):
            controls.append(_reject(name,
                lambda candidate=candidate: binding.bind_image(candidate, final64)))
            if artifact is not None:
                copied.append(artifact)
        assert len(controls) == len({row['name'] for row in controls}) == 93
        assert all(row['rejected'] for row in controls)
        assert inputs == frozen_inputs
        assert [final64, final32] == frozen_images
        assert binding.bind_image(inputs, final64) == proof64
        assert binding.bind_image(inputs, final32) == proof32
        for path, expected in sources.items():
            assert identity(path) == expected
        for row in copied:
            assert identity(row['path']) == row
        report.update(status='PASS', input_sha256=proof64['input_sha256'],
            images=[proof64, proof32], both_image_classes_bound=True,
            complete_proofs_equal_except_image_class=True,
            final_image_refusals=66, inventory_refusals=19, object_refusals=8,
            total_refusals=len(controls), controls=controls,
            copied_object_artifacts=(copied if output is not None else
                [{key: value for key, value in row.items() if key != 'path'} for row in copied]),
            copied_objects_retained=output is not None,
            original_inputs_and_parsed_images_unchanged=True,
            complete_original_inventory_reread_after_controls=True,
            source_inputs_reread=True)
        return report
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        if output is not None:
            _json(output / 'report.json', report)
        if temporary is not None:
            temporary.cleanup()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, required=True)
    parser.add_argument('--linked', type=Path, required=True)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    # This imports the unchanged runtime's image reader only at the CLI entry.
    # It does not build a runtime, call a compiler, or execute a subject.
    from disk_init_syscall_start_runtime_build_support import image_elf
    raw_inputs = args.inputs.read_bytes()
    raw64, raw32 = args.linked.read_bytes(), args.image.read_bytes()
    report = None
    try:
        report = run(json.loads(raw_inputs), image_elf(raw64), image_elf(raw32),
                     output=args.output)
        assert args.inputs.read_bytes() == raw_inputs
        assert args.linked.read_bytes() == raw64 and args.image.read_bytes() == raw32
        report.update(input_file=identity(args.inputs), linked=identity(args.linked),
                      image=identity(args.image), final_image_files_reread=True)
    except BaseException as error:
        if report is not None:
            report.update(status='FAIL', error=repr(error))
        raise
    finally:
        if report is not None:
            _json(args.output / 'report.json', report)
    print(json.dumps({key: report[key] for key in (
        'status', 'final_image_refusals', 'inventory_refusals', 'object_refusals',
        'total_refusals', 'subject_calls', 'compilations', 'guest_executions')},
        sort_keys=True))


if __name__ == '__main__':
    main()
