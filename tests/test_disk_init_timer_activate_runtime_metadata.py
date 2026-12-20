#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain all 56 predecessor controls and bind runtime102's complete timer ABI."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer runtime metadata qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_timer_activate_runtime as runtime
import disk_init_timer_activate_runtime_build_support as native
import disk_init_timercall_runtime_binding as metadata
import test_disk_init_import_start_runtime_metadata as retained

SCHEMA = 'heptakernel.disk-init-timer-activate-runtime-metadata-controls.v1'
OLD_CONTROLS, NEW_CONTROLS, TOTAL_CONTROLS = 56, 48, 104


def timer_controls(current, paths, images, output, controls):
    before = len(controls)
    objects, digests = current['object_paths'], current['object_sha256']
    caller, provider = current['timer_activate']['caller'], current['timer_activate_selected_provider']
    inputs = native.bootcall_inputs(current)
    assert len(objects) == len(digests) == 102 and objects[101] == caller['path']
    proof = metadata.bind_image(objects, digests, caller, provider, images[0])
    assert proof == metadata.bind_image(objects, digests, caller, provider, images[1])
    assert proof['object_inventory_count'] == 102 and proof['contributor_object_index'] == 101

    def bind(path):
        return metadata.bind_image(objects, digests, caller, provider, runtime.elf(path.read_bytes()))

    for path, image in zip(paths, images, strict=True):
        prefix, raw = str(image['bits']), path.read_bytes()
        section = image['sections']['.hia.tabi']
        assert section['size'] == len(section['data']) == 672
        for name, offset in (('header', 0), ('signature', 32 + 40), ('second-record', 32 + 320), ('last-byte', 671)):
            at = section['offset'] + offset
            changed = retained.patch_file(path, output, prefix + '-timer-' + name + '.elf',
                at, raw[at:at + 1], bytes([raw[at] ^ 1]))
            retained.reject(prefix + '-timer-' + name, lambda: bind(changed), controls, 'complete-contract-ten-metadata')
        for field, value in (('type', 8), ('flags', 2), ('alignment', 16), ('size', 671), ('size', 673)):
            at, encoding, old = retained.section_header_field(raw, image, section, field)
            name = prefix + '-timer-section-' + field + '-' + str(value)
            changed = retained.patch_file(path, output, name + '.elf', at,
                struct.pack(encoding, old), struct.pack(encoding, value))
            retained.reject(name, lambda: bind(changed), controls, 'exact-contract-ten-section')
        for export in (native.EXPORT, native.TIMER):
            for field in ('info', 'other', 'size', 'value'):
                at, encoding, old = retained.symbol_entry_field(raw, image, export, field)
                name = prefix + '-' + export + '-' + field
                changed = retained.patch_file(path, output, name + '.elf', at,
                    struct.pack(encoding, old), struct.pack(encoding, old + 1))
                retained.reject(name, lambda: bind(changed), controls, 'actual-timer-export-symbol')
        text = image['sections']['.text']
        for label, address in (
            ('caller-tail', proof['caller']['text_base'] + proof['caller']['text_bytes'] - 1),
            ('provider-tail', proof['provider']['text_base'] + proof['provider']['text_bytes'] - 1),
            ('call-rel32', proof['caller']['text_base'] + proof['caller']['relocations'][0]['offset'])):
            at = address - text['address']
            byte = text['data'][at:at + 1]
            changed = retained.patch_text(path, image, output, prefix + '-timer-' + label + '.elf',
                address, byte, bytes([byte[0] ^ 1]))
            retained.reject(prefix + '-timer-' + label, lambda: bind(changed), controls, 'complete-timer-native-text')
    for name in ('omitted', 'duplicated', 'reordered-prefix', 'changed-digest'):
        changed = copy.deepcopy(inputs)
        if name == 'changed-digest':
            changed['object_sha256'][101] = '0' * 64
        else:
            for key in ('object_paths', 'object_sha256'):
                if name == 'omitted':
                    assert changed[key].pop() == inputs[key][101]
                elif name == 'duplicated':
                    changed[key].append(changed[key][101])
                else:
                    changed[key][0], changed[key][1] = changed[key][1], changed[key][0]
        retained.reject('current102-' + name, lambda: native.bootcall.require_extension(inputs, changed),
            controls, 'exact102-input-custody')
    original = Path(caller['path']).read_bytes()
    section = native.object_elf(original)['sections']['.hia.tabi']
    for name, offset in (('header', 0), ('signature', 32 + 40), ('contract', 32 + 312)):
        at = section['offset'] + offset
        changed = retained.patch_file(Path(caller['path']), output, 'raw-timer-' + name + '.o',
            at, original[at:at + 1], bytes([original[at] ^ 1]))
        altered = {**caller, 'path': str(changed), 'object_sha256': native.sha(changed.read_bytes())}
        changed_paths = [*objects[:101], altered['path']]
        changed_hashes = [*digests[:101], altered['object_sha256']]
        retained.reject('raw-timer-' + name,
            lambda: metadata.bind_image(changed_paths, changed_hashes, altered, provider, images[0]),
            controls, 'raw-contract-ten-with-updated-subject-digest')
    extra = output / 'unaccounted-timercall.o'
    extra.write_bytes(original)
    retained.reject('current102-unaccounted-timercall-contributor',
        lambda: metadata.bind_image(objects + [str(extra)], digests + [caller['object_sha256']], caller, provider, images[0]),
        controls, 'complete-timercall-contributor-inventory')
    assert len(controls) - before == NEW_CONTROLS
    return proof


def run(runtime_report, output):
    runtime_report, output = Path(runtime_report).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), runtime_report=native.identity(runtime_report),
        runtime_qualified=False, full_linux_acceptance='HOLD', native_executions=0,
        guest_executions=0, changed_image_executions=0)
    try:
        built = runtime.verify_runtime(runtime_report)
        assert built['status'] == 'BUILT'
        assert native.identity(Path(retained.__file__))['sha256'] == 'ce838ec435b4497b56858355af28a3774dda41a1b33a76ddeee863399105e80e'
        current = built['native']
        assert current['schema'] == native.SCHEMA and current['linked_object_count'] == 102
        prefix101 = native.read_preserved_runtime(current)
        layer100 = native.base.read_preserved_runtime(prefix101)
        layer99 = native.base.base.read_preserved_runtime(layer100)
        assert current['object_paths'][:101] == prefix101['object_paths']
        assert current['object_sha256'][:101] == prefix101['object_sha256']
        assert current['ordinary_graph_sizes'] == prefix101['ordinary_graph_sizes']
        paths = [Path(built['executable'][name]['path']) for name in ('linked', 'image')]
        images = [runtime.elf(path.read_bytes()) for path in paths]
        assert [image['bits'] for image in images] == [64, 32]
        originals = {str(path): native.identity(path) for path in [*paths, *map(Path, current['object_paths'])]}
        projection = retained.source_guard.check(ROOT)
        controls = []
        # These functions are the unchanged original implementations. Their
        # complete verified101 prefix owns all ordinary/bootcall metadata in
        # these actual102 images; the new object contributes only .hia.tabi.
        old_metadata = retained.metadata_controls(prefix101, layer100, layer99, paths, images, output, controls)
        assert len(controls) == 50
        assert [row['name'] for row in controls] == retained.source_guard.original_case_names()
        retained.coordinator_tail_controls(prefix101, paths, images, output, controls)
        assert len(controls) == OLD_CONTROLS
        current_metadata = timer_controls(current, paths, images, output, controls)
        assert current_metadata == built['executable']['executable_binding']['timer_activate_metadata_binding']
        assert old_metadata['metadata_sha256'] == built['executable']['executable_binding']['bootcall_aggregate']['metadata_sha256']
        assert len(controls) == len({row['name'] for row in controls}) == TOTAL_CONTROLS
        assert all(row['status'] == 'REJECT' and row['executed'] is False for row in controls)
        assert native.identity(runtime_report) == report['runtime_report']
        assert {name: native.identity(name) for name in originals} == originals
        assert retained.source_guard.check(ROOT) == projection
        report.update(status='PASS', current_native_object_count=102, original_prefix_object_count=101,
            assembly_call_sites=31, original_rejected_controls=OLD_CONTROLS,
            added_timer_controls=NEW_CONTROLS, rejected_controls=TOTAL_CONTROLS, controls=controls,
            original56_control_implementations_unmodified=True,
            original56_controls_applied_to_actual102_images=True,
            old_metadata_bound_to_exact_preserved101_prefix=True,
            current_timercall_bound_to_complete102_inventory=True,
            timer_metadata=current_metadata, retained_bootcall_metadata=old_metadata,
            original_source_projection=projection, original_artifacts=originals,
            whole_image_receipt_not_used_as_negative_control=True,
            all_original_sources_objects_and_images_reread=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        native.write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = run(args.runtime_report, args.output)
    print(json.dumps({key: report[key] for key in ('status', 'current_native_object_count',
        'original_rejected_controls', 'added_timer_controls', 'rejected_controls',
        'native_executions', 'guest_executions')}))


if __name__ == '__main__':
    main()
