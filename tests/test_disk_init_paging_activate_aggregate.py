#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inspect three original bootcall callers and five original terminals as bytes.

This bounded eight-object link qualifies the aggregate observer and historical
prefix handling. It never constructs or qualifies the complete 94-object
runtime, executes native instructions, or supplies hardware admission credit.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Paging aggregate controls require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_boot_stack as stack
import disk_init_paging_activate_runtime_build_support as owner

activation, stopping = owner.base, owner.base.base
bootcall = owner.bootcall
SCHEMA = 'heptakernel.disk-init-paging-activate-aggregate-controls.v1'


def source_paths():
    return {Path(__file__).resolve(), Path(owner.__file__).resolve(),
            Path(activation.__file__).resolve(), Path(stopping.__file__).resolve(),
            *bootcall.source_paths(), *stack.source_paths()}


def read_component(path, module):
    receipt = owner.identity(path)
    result = json.loads(Path(receipt['path']).read_bytes())
    module.verify(result)
    assert owner.identity(path) == receipt
    return result, receipt


def reject(label, action, rows, *, image=None, artifact=None):
    try:
        action()
    except (AssertionError, ValueError) as error:
        rows.append(dict(name=label, status='REJECT', image_bits=image,
                         reason=type(error).__name__ + ': ' + str(error), artifact=artifact))
    else:
        raise AssertionError('changed input accepted: ' + label)


def link_images(output, name, paths, hashes, tools):
    directory = output / name
    directory.mkdir()
    script = directory / 'link.ld'
    script.write_text('ENTRY(native_disk_init_activation_start)\n'
        'SECTIONS { . = 0x100000; .text : { *(.text) } '
        '.hia.babi 0 : { *(.hia.babi) } /DISCARD/ : { *(.note.GNU-stack) } }\n')
    before = owner.identity(script)
    linked, image = directory / 'linked.elf', directory / 'image32.elf'
    with owner.sealed_objects(paths, hashes) as sealed:
        owner._run(directory, 'link', [tools['ld']['path'], '-nostdlib', '-z', 'noexecstack',
            '-z', 'max-page-size=0x1000', '-T', script, '-o', linked, *sealed['paths']],
            pass_fds=sealed['descriptors'])
        owner.verify_originals(paths, sealed['payloads'])
        seals = dict(objects=len(paths), object_sha256=sealed['sha256'], seals=sealed['seals'])
    assert not owner._run(directory, 'undefined', [tools['nm']['path'], '-u', linked]).strip()
    owner._run(directory, 'convert', [tools['objcopy']['path'], '-O', 'elf32-i386', linked, image])
    assert owner.identity(script) == before
    return (linked, image), dict(linked=owner.identity(linked), image=owner.identity(image),
                               linker=before, sealed_inputs=seals)


def section_field(raw, image, field, value):
    changed = bytearray(raw)
    if image['bits'] == 64:
        table = struct.unpack_from('<Q', raw, 40)[0]
        stride = struct.unpack_from('<H', raw, 58)[0]
        offsets = dict(type=(4, 'I'), flags=(8, 'Q'), offset=(24, 'Q'), size=(32, 'Q'), alignment=(48, 'Q'))
    else:
        table = struct.unpack_from('<I', raw, 32)[0]
        stride = struct.unpack_from('<H', raw, 46)[0]
        offsets = dict(type=(4, 'I'), flags=(8, 'I'), offset=(16, 'I'), size=(20, 'I'), alignment=(32, 'I'))
    at, form = offsets[field]
    struct.pack_into('<' + form, changed, table + image['sections']['.hia.babi']['index'] * stride + at, value)
    return bytes(changed)


def replace(raw, at, value):
    changed = bytearray(raw)
    assert 0 <= at and at + len(value) <= len(changed)
    changed[at:at + len(value)] = value
    return bytes(changed)


def bind_all(built, old_activation, old_stop, inputs, final):
    aggregate = bootcall.bind_image(inputs, final)
    paging_rows = owner.paging_activate_text_binding(built, final)
    activation_rows = activation.activation_start_text_binding(old_activation, final, bootcall_inputs=inputs)
    stop_rows = stopping.stop_start_text_binding(old_stop, final, bootcall_inputs=inputs)
    return dict(aggregate=aggregate, paging=paging_rows, activation=activation_rows, stop=stop_rows)


def image_controls(output, path, built, old_activation, old_stop, inputs, baseline, controls):
    original = path.read_bytes()
    final = owner.image_elf(original)
    bits = final['bits']
    metadata = final['sections']['.hia.babi']
    section_at = metadata['offset']
    mutations = []
    for field, value in (('type', 8), ('flags', 2), ('alignment', 16),
                         ('size', metadata['size'] + 8), ('size', metadata['size'] - 8),
                         ('offset', section_at + 8)):
        mutations.append((f'section-{field}-{value}', section_field(original, final, field, value)))
    for index, block in enumerate(baseline['aggregate']['metadata_blocks']):
        at = section_at + block['offset']
        for name, offset, data in (
            ('magic', 0, b'XIABCW01'), ('version', 8, struct.pack('<Q', 2)),
            ('record-count', 16, struct.pack('<Q', block['records'] + 1)),
            ('record-width', 24, struct.pack('<Q', 328)),
            ('export-kind', 32, struct.pack('<Q', 1)),
            ('export-effects', 64, struct.pack('<Q', 22)),
            ('export-contract', 344, struct.pack('<Q', 5)),
        ):
            mutations.append((f'block-{index}-{name}', replace(original, at + offset, data)))
    data = metadata['data']
    chunks = [data[:672], data[672:1664], data[1664:]]
    for name, changed in (
        ('reordered-blocks', chunks[1] + chunks[0] + chunks[2]),
        ('duplicate-third-block', chunks[0] + chunks[1] + chunks[1]),
        ('gap-before-third', data[:1664] + bytes(8) + data[1664:-8]),
        ('overlapped-third', data[:1656] + chunks[2] + data[-8:]),
    ):
        assert len(changed) == len(data)
        mutations.append((name, replace(original, section_at, changed)))
    bound_rows = {**baseline['stop'], **baseline['activation'], **baseline['paging']}
    assert len(bound_rows) == 8
    text = final['sections']['.text']
    for name, row in bound_rows.items():
        at = text['offset'] + row['text_base'] - text['address']
        mutations.append(('text-' + name, replace(original, at, bytes([original[at] ^ 1]))))
    for caller in baseline['aggregate']['callers']:
        for index, relocation in enumerate(caller['relocations']):
            at = text['offset'] + caller['text_base'] - text['address'] + relocation['offset']
            mutations.append((f'relocation-{next(iter(caller["exports"]))}-{index}',
                              replace(original, at, bytes([original[at] ^ 1]))))
    assert len(mutations) == 44
    directory = output / ('controls-' + str(bits))
    directory.mkdir()
    for name, changed in mutations:
        target = directory / (name + '.elf')
        target.write_bytes(changed)
        receipt = owner.identity(target)
        reject(f'{bits}-{name}', lambda: bind_all(built, old_activation, old_stop, inputs,
               owner.image_elf(target.read_bytes())), controls, image=bits, artifact=receipt)
        assert owner.identity(target) == receipt
    reject(f'{bits}-implicit-activation-extension',
        lambda: activation.activation_start_text_binding(old_activation, final), controls, image=bits)
    reject(f'{bits}-implicit-stop-extension',
        lambda: stopping.stop_start_text_binding(old_stop, final), controls, image=bits)
    assert path.read_bytes() == original


def inventory_controls(output, inputs, prefix, final, controls):
    variants = []
    def variant(name):
        value = copy.deepcopy(inputs)
        variants.append((name, value))
        return value
    value = variant('prefix-path-order')
    value['object_paths'][0:2] = value['object_paths'][1::-1]
    value['object_sha256'][0:2] = value['object_sha256'][1::-1]
    variant('prefix-object-digest')['object_sha256'][0] = '0' * 64
    variant('new-object-digest')['object_sha256'][-1] = '0' * 64
    value = variant('prefix-caller-signature')
    value['callers'][0]['exports'][stopping.EXPORT][1] = 2
    value = variant('new-caller-signature')
    value['callers'][2]['imports'][owner.component.RELOAD][0][0] = 2
    variant('caller-order')['callers'].reverse()
    variant('missing-original-caller')['callers'].pop(1)
    variant('missing-new-caller')['callers'].pop()
    value = variant('missing-new-object-and-caller')
    value['object_paths'].pop(); value['object_sha256'].pop(); value['callers'].pop()
    value = variant('duplicate-caller')
    value['callers'].append(copy.deepcopy(value['callers'][-1]))
    variant('input-schema')['schema'] = 'unrecognized'
    variant('unaccounted-input-field')['unchecked'] = True
    value = variant('truncated-predecessor')
    value['object_paths'] = value['object_paths'][:6]
    value['object_sha256'] = value['object_sha256'][:6]
    value['callers'] = value['callers'][:1]
    assert len(variants) == 13
    for name, value in variants:
        target = output / (name + '.json')
        owner.write_json(target, value)
        reject('inventory-' + name, lambda: bootcall.bind_image(
            bootcall.require_extension(prefix, json.loads(target.read_bytes())), final),
            controls, artifact=owner.identity(target))


def static_stack(component, binding, final, decoder):
    text = final['sections']['.text']
    instructions = stack.decode(text['data'], text['address'], decoder['path'])
    spans = [(row['text_base'], row['text_base'] + row['text_bytes']) for row in binding.values()]
    symbols = {name: row['value'] for name, row in final['symbols'].items()}
    analyzer = stack.Analyzer(instructions, spans, symbols, -1, 1 << 20)
    caller = analyzer.function(symbols[owner.EXPORT])
    terminals = {name: analyzer.function(symbols[name]) for name in owner.PROVIDERS}
    return dict(schema='heptakernel.paging-activate-component-stack-observation.v1', status='PASS',
        caller_export=owner.EXPORT, caller=caller, terminals=terminals,
        caller_transitive_stack_bytes=caller['bytes'], one_external_call_plus_caller_bytes=8 + caller['bytes'],
        terminal_transitive_stack_bytes={name: row['bytes'] for name, row in terminals.items()},
        reachable_functions=len(analyzer.functions), decoder=decoder,
        source=component['binding']['source'], static_inspection_only=True, runtime_stack_qualified=False,
        guest_executions=0, privileged_host_executions=0,
        limitation='Runtime entry debt, scalar provenance and complete boot/fault/syscall path proofs remain separate.')


def run(stop_report, activation_report, paging_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', complete_runtime_checked=False,
        expected_full_runtime_native_objects=94, native_executions=0, guest_executions=0,
        privileged_host_executions=0, runtime_qualified=False, full_linux_acceptance='HOLD')
    try:
        stop, stop_id = read_component(stop_report, stopping.component)
        activate, activate_id = read_component(activation_report, activation.component)
        paging, paging_id = read_component(paging_report, owner.component)
        component_receipts = dict(stop=stop_id, activation=activate_id, paging=paging_id)
        sources = {str(path.relative_to(ROOT)): owner.identity(path) for path in source_paths()}
        for relative, receipt in sources.items():
            destination = output / 'inputs' / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / relative).read_bytes()
            assert len(raw) == receipt['bytes'] and owner.sha(raw) == receipt['sha256']
            destination.write_bytes(raw)
        standalone = dict(stop_report=stop['terminals'][stopping.REPORT])
        standalone.update({key: activate['terminals'][name] for name, key in activation.PROVIDERS.items()})
        standalone.update({key: paging['terminals'][name] for name, key in owner.PROVIDERS.items()})
        rows = [*standalone.values(), stop['caller'], activate['caller'], paging['caller']]
        paths = [row['path'] for row in rows]
        hashes = [row['object_sha256'] for row in rows]
        assert len(paths) == len(set(paths)) == 8 and len(standalone) == 5
        built = dict(stop_start=stop, activation_start=activate, paging_activate=paging,
                     standalone=standalone, object_paths=paths, object_sha256=hashes)
        old_activation = dict(built, object_paths=paths[:-1], object_sha256=hashes[:-1])
        old_stop = dict(built, object_paths=paths[:6], object_sha256=hashes[:6])
        inputs = owner.bootcall_inputs(built)
        prefix = activation.bootcall_inputs(old_activation)
        assert bootcall.require_extension(prefix, inputs) == inputs
        tools = paging['tools']
        assert tools == activate['tools'] == stop['tools']
        decoder = owner.identity(shutil.which('objdump'))
        images, link = link_images(output, 'three-callers', paths, hashes, tools)
        prefix_images, prefix_link = link_images(output, 'two-callers', paths[:-1], hashes[:-1], tools)
        bindings = [bind_all(built, old_activation, old_stop, inputs, owner.image_elf(path.read_bytes()))
                    for path in images]
        assert bindings[0] == bindings[1]
        aggregate = bindings[0]['aggregate']
        assert (aggregate['object_inventory_count'], aggregate['contributing_objects'],
                aggregate['metadata_bytes'], aggregate['metadata_records'], aggregate['external_call_sites']) == (8, 3, 2656, 8, 5)
        assert [(row['object_index'], row['offset'], row['bytes']) for row in aggregate['metadata_blocks']] == [
            (5, 0, 672), (6, 672, 992), (7, 1664, 992)]
        for path in prefix_images:
            final = owner.image_elf(path.read_bytes())
            activation.activation_start_text_binding(old_activation, final)
            stopping.stop_start_text_binding(old_stop, final, bootcall_inputs=prefix)
            assert bootcall.bind_image(prefix, final)['metadata_bytes'] == 1664
        controls = []
        for path, baseline in zip(images, bindings, strict=True):
            image_controls(output, path, built, old_activation, old_stop, inputs, baseline, controls)
        inventory_controls(output, inputs, prefix, owner.image_elf(images[0].read_bytes()), controls)
        assert len(controls) == len({row['name'] for row in controls}) == 105
        measured = static_stack(paging, bindings[0]['paging'], owner.image_elf(images[0].read_bytes()), decoder)
        owner.write_json(output / 'stack.json', measured)
        owner.write_json(output / 'controls.json', controls)
        for part, receipt, module in ((stop, stop_id, stopping.component),
                                      (activate, activate_id, activation.component),
                                      (paging, paging_id, owner.component)):
            assert read_component(receipt['path'], module) == (part, receipt)
        for path, digest in zip(paths, hashes, strict=True):
            assert owner.sha(Path(path).read_bytes()) == digest
        for receipt in [*component_receipts.values(), *tools.values(), decoder]:
            assert owner.identity(receipt['path']) == receipt
        for relative, receipt in sources.items():
            assert owner.identity(ROOT / relative) == receipt
            assert owner.sha((output / 'inputs' / relative).read_bytes()) == receipt['sha256']
        for pair in (link, prefix_link):
            for key in ('linked', 'image', 'linker'):
                assert owner.identity(pair[key]['path']) == pair[key]
        report.update(status='PASS', component_reports=component_receipts, source_inputs=sources,
            tools=tools, decoder=decoder, object_paths=paths, object_sha256=hashes,
            bounded_object_inventory_count=8, linked=link, historical_two_caller_link=prefix_link,
            binding=bindings[0], same_binding_in_elf64_and_elf32=True,
            historical_two_caller_default_preserved=True, historical_extension_requires_explicit_complete_inputs=True,
            rejected_controls=len(controls), changed_elf_controls=88, implicit_extension_rejections=4,
            inventory_rejections=13, controls=owner.identity(output / 'controls.json'),
            component_stack=measured, stack=owner.identity(output / 'stack.json'),
            original_object_files_unchanged=True, all_input_identities_reread=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        owner.write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stop-report', type=Path, required=True)
    parser.add_argument('--activation-report', type=Path, required=True)
    parser.add_argument('--paging-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = run(args.stop_report, args.activation_report, args.paging_report, args.output)
    print(json.dumps({key: report[key] for key in ('status', 'bounded_object_inventory_count',
        'rejected_controls', 'native_executions', 'guest_executions', 'runtime_qualified')}, sort_keys=True))


if __name__ == '__main__':
    main()
