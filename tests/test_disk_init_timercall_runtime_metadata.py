#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind real timer-call objects in ELF64/ELF32 without entering either image.

The released producer is fully revalidated. Its archived original timer
terminal is reused as bytes; only the new caller is freshly compiled here.
The complete 102-object build remains a separate required qualification.
"""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer-call metadata tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_timer_activate_build_support as component
import disk_init_timer_activate_runtime_build_support as runtime
import disk_init_timercall_runtime_binding as owner


def command(output, name, arguments, **options):
    result = subprocess.run(list(map(str, arguments)), capture_output=True, **options)
    (output / (name + '.stdout')).write_bytes(result.stdout)
    (output / (name + '.stderr')).write_bytes(result.stderr)
    assert result.returncode == 0 and not result.stderr, (arguments, result.returncode, result.stderr)
    return result.stdout


def run(compiler_dir, output):
    output, compiler_dir = Path(output).resolve(), Path(compiler_dir).resolve()
    output.mkdir(parents=True, exist_ok=False)
    qualification = component.compiler_support.validate_compiler(compiler_dir)
    caller = component.compile_source(output / 'caller', compiler_dir / 'compiler-rebuilt-2', component.SOURCE.read_bytes())
    terminals = compiler_dir / 'qualification/actual-terminal-link/actual-terminals'
    name = component.TIMER
    source = terminals / (name + '-first.hepta')
    original = terminals / (name + '-first.o')
    repeat = terminals / (name + '-repeat.o')
    named = terminals / (name + '.o')
    assert source.read_bytes() == component.terminal_source(name).read_bytes()
    assert (terminals / (name + '-repeat.hepta')).read_bytes() == source.read_bytes()
    assert original.read_bytes() == repeat.read_bytes()
    assert original.read_bytes() == (terminals / (name + '-first.stdout')).read_bytes()
    assert repeat.read_bytes() == (terminals / (name + '-repeat.stdout')).read_bytes()
    assert component.sha(original.read_bytes()) == 'cb1f690ce0d4af733974e646bc71da2642934d25ea066118b2d7106596124f81'
    assert component.sha(named.read_bytes()) == '59ceac9cdeb1c7e48ed3efff83c00f6e3fcef3891c25304e610b8b66bf28ba80'
    provider = dict(path=str(named), object_sha256=component.sha(named.read_bytes()),
        native=component.identity(original), source_sha256=component.sha(source.read_bytes()),
        native_binding=component.terminal_binding(original.read_bytes(), named.read_bytes(), name))
    tools = {name: str(Path(shutil.which(name)).resolve()) for name in ('ld', 'nm', 'objcopy')}
    tools_before = {name: component.identity(path) for name, path in tools.items()}
    static_link = component.link_static(output / 'static-component', caller, {name: provider}, tools)
    stack = runtime.measure_component_stack(dict(caller=caller, terminals={name: provider}, static_link=static_link))
    linked, converted = output / 'timer-actual.elf', output / 'timer-actual.elf32'
    paths = [caller['path'], provider['path']]
    hashes = [caller['object_sha256'], provider['object_sha256']]
    with component.sealed_objects(paths, hashes) as sealed:
        command(output, 'link', [tools['ld'], '-nostdlib', '-z', 'noexecstack',
            '-e', component.EXPORT, '-Ttext=0x100000', '-o', linked, *sealed['paths']],
            pass_fds=sealed['descriptors'])
        component.verify_originals(paths, sealed['payloads'])
    assert not command(output, 'undefined', [tools['nm'], '-u', linked])
    command(output, 'convert', [tools['objcopy'], '-O', 'elf32-i386', linked, converted])
    images = [runtime.image_elf(path.read_bytes()) for path in (linked, converted)]
    assert [image['bits'] for image in images] == [64, 32]
    bindings = [owner.bind_image(paths, hashes, caller, provider, image) for image in images]
    assert bindings[0] == bindings[1]
    binding, controls = bindings[0], []

    def reject(label, operation):
        try:
            operation()
        except (AssertionError, KeyError, ValueError, struct.error) as error:
            controls.append(dict(name=label, rejected=True, exception=type(error).__name__))
        else:
            raise AssertionError(('invalid timer metadata/text accepted', label))

    for path, image in zip((linked, converted), images, strict=True):
        prefix = str(image['bits'])
        raw, section = path.read_bytes(), image['sections'][owner.contract.SECTION]
        for label, position in (('header', 0), ('record-signature', 32 + 40),
                                ('import-name', 32 + 320 + 168), ('last-byte', 671)):
            changed = bytearray(raw)
            changed[section['offset'] + position] ^= 1
            reject(prefix + '-metadata-' + label, lambda changed=changed:
                owner.bind_image(paths, hashes, caller, provider, runtime.image_elf(changed)))
        for field, value in (('type', 8), ('flags', 2), ('alignment', 16), ('size', 671), ('size', 673)):
            changed = copy.deepcopy(image)
            changed['sections'][owner.contract.SECTION][field] = value
            reject(prefix + '-section-' + field + '-' + str(value), lambda changed=changed:
                owner.bind_image(paths, hashes, caller, provider, changed))
        for label, data in (('truncated', section['data'][:-1]), ('tail', section['data'] + bytes(8))):
            changed = copy.deepcopy(image)
            changed['sections'][owner.contract.SECTION].update(data=data, size=len(data))
            reject(prefix + '-' + label, lambda changed=changed:
                owner.bind_image(paths, hashes, caller, provider, changed))
        for symbol in (owner.EXPORT, owner.TIMER):
            for field, value in (('info', 16), ('other', 1), ('size', image['symbols'][symbol]['size'] + 1), ('section', 0)):
                changed = copy.deepcopy(image)
                changed['symbols'][symbol][field] = value
                reject(prefix + '-' + symbol + '-' + field, lambda changed=changed:
                    owner.bind_image(paths, hashes, caller, provider, changed))
        text = image['sections']['.text']
        for label, address in (
            ('caller-tail', binding['caller']['text_base'] + binding['caller']['text_bytes'] - 1),
            ('provider-tail', binding['provider']['text_base'] + binding['provider']['text_bytes'] - 1),
            ('rel32-target', binding['caller']['text_base'] + binding['caller']['relocations'][0]['offset'])):
            changed = bytearray(raw)
            changed[text['offset'] + address - text['address']] ^= 1
            reject(prefix + '-' + label, lambda changed=changed:
                owner.bind_image(paths, hashes, caller, provider, runtime.image_elf(changed)))
    reject('missing-provider', lambda: owner.bind_image(paths[:1], hashes[:1], caller, provider, images[0]))
    reject('wrong-object-digest', lambda: owner.bind_image(paths, ['0' * 64, hashes[1]], caller, provider, images[0]))
    reject('duplicate-object-path', lambda: owner.bind_image(paths + [paths[0]], hashes + [hashes[0]], caller, provider, images[0]))
    extra = output / 'unaccounted-timercall.o'
    extra.write_bytes(Path(caller['path']).read_bytes())
    reject('unaccounted-timercall-contributor', lambda: owner.bind_image(paths + [str(extra)],
        hashes + [caller['object_sha256']], caller, provider, images[0]))
    # Update object digests, so structural checks are reached instead of only the custody check.
    original_caller = Path(caller['path']).read_bytes()
    caller_meta = owner.object_elf(original_caller)['sections'][owner.contract.SECTION]
    for label, position in (('object-header', 0), ('object-signature', 32 + 40), ('object-contract', 32 + 312)):
        changed = bytearray(original_caller)
        changed[caller_meta['offset'] + position] ^= 1
        target = output / (label + '.o')
        target.write_bytes(changed)
        changed_caller = {**caller, 'path': str(target), 'object_sha256': owner.sha(changed)}
        reject(label, lambda changed_caller=changed_caller: owner.bind_image(
            [changed_caller['path'], paths[1]], [changed_caller['object_sha256'], hashes[1]],
            changed_caller, provider, images[0]))
    assert len(controls) == 51
    assert component.compiler_support.validate_compiler(compiler_dir) == qualification
    assert {name: component.identity(path) for name, path in tools.items()} == tools_before
    assert [owner.bind_image(paths, hashes, caller, provider, runtime.image_elf(path.read_bytes()))
        for path in (linked, converted)] == bindings
    report = dict(schema='heptakernel.disk-init-timercall-runtime-metadata-regression.v1',
        status='PASS_REAL_OBJECT_METADATA_AND_COMPONENT_STACK', qualification=qualification,
        caller=caller, archived_original_provider=provider,
        original_provider_source=component.identity(source), linked_images=[component.identity(path) for path in (linked, converted)],
        binding=binding, standalone_component_stack=stack, negative_controls=controls,
        fresh_caller_empty_PATH_compiles=2, fresh_kernel_compiles=0,
        caller_and_provider_complete_native_bytes_bound=True, actual_elf_bits=[64, 32],
        original_timer_provider_taken_from_released_qualification=True,
        all_102_objects_built=False, full_runtime_stack_proved=False,
        image_loaded_on_host=False, native_entries=0, guest_executions=0, runtime_qualified=False)
    component.write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--timercall-compiler-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = run(args.timercall_compiler_dir, args.output)
    print(json.dumps(dict(status=report['status'], negative_controls=len(report['negative_controls']),
        caller_sha256=report['caller']['object_sha256'],
        required_stack_bytes=report['standalone_component_stack']['required_stack_bytes'],
        native_entries=0, guest_executions=0)))


if __name__ == '__main__':
    main()
