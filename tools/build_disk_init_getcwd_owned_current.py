#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the explicit 102-object owned-getcwd image from qualified compilers."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned-getcwd build verification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import disk_init_callback_dispatch_runtime_build_support as native
import disk_init_getcwd_owned_frame_build_support as candidate
import disk_init_getcwd_owned_selection_support as selection
import disk_init_getcwd_owned_current_support as current

SCHEMA = 'heptakernel.disk-init-getcwd-owned-current-source-build.v1'
COMPILERS = runtime.COMPILERS
FALSE_CLAIMS = ('runtime_qualified', 'guest_qualified', 'default_runtime_integrated',
               'unified_mixed_profile_gate_claimed', 'mixed_profile_prelink_claimed')
CHILDREN = {'native': 'native101/report.json', 'candidate': 'candidate/report.json',
            'selection': 'selection.json', 'image': 'image/link-report.json'}
COMPILER_KEYS = {
    'core-compiler': 'core', 'kernel-compiler-dir': 'kernel',
    'views-compiler-dir': 'views', 'subviews-compiler-dir': 'subviews',
    'disjoint-compiler-dir': 'disjoint', 'capture-compiler-dir': 'capture',
    'user-frame-compiler-dir': 'frame', 'irq-compiler-dir': 'irq',
    'vm-views-compiler-dir': 'vm_views', 'user-views-compiler-dir': 'user_views',
    'anoncall-compiler-dir': 'anoncall', 'bootcall-compiler-dir': 'bootcall',
    'timercall-compiler-dir': 'timercall'}
require, identity = current.require, current.identity
same, read_receipt = current.same, current.read_receipt


def write_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + '.new')
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n')
    temporary.replace(path)


def source_paths():
    paths = set(runtime.source_paths()) | set(candidate.source_paths())
    paths |= set(current.syscall_stack.source_paths(callback_kind='native-dispatch'))
    # The retained source manifests include historical observer inputs as well
    # as Python modules. Capture them before compilation, not after discovering
    # them in the final selection or native ancestry report.
    disk_observer = current.guest.support.disk
    for observer in (disk_observer, disk_observer.previous, disk_observer.previous.previous):
        paths.update((observer.FIXTURE, observer.LINKER))
    paths.add(current.guest.boot_author.SOURCE)
    modules = (native, candidate, selection, selection.provider_binding,
               selection.runtime_owner, selection.original_owner, current,
               current.link, current.guest, current.author, runtime)
    paths.update(Path(module.__file__).resolve() for module in modules)
    paths.update((Path(__file__).resolve(), current.author.BOOT,
                  current.author.LINKER, current.author.STACK,
                  ROOT / 'docs/disk-init-getcwd-owned-current-build.md',
                  ROOT / 'tests/test_disk_init_getcwd_owned_current_build.py'))
    require(all(path.resolve().is_relative_to(ROOT) for path in paths),
            'A build source is outside the repository')
    return sorted(path.resolve() for path in paths)


def capture_sources(output):
    records = {}
    for path in source_paths():
        relative = str(path.relative_to(ROOT))
        raw = path.read_bytes()
        row = current.link._receipt(path, raw)
        destination = output / 'inputs/source' / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)
        records[relative] = row
    return records


def verify_sources(report):
    records = report['source_inputs']
    expected = {str(path.relative_to(ROOT)): path for path in source_paths()}
    require(set(records) == set(expected), 'Complete build source inventory differs')
    directory = Path(report['output']) / 'inputs/source'
    paths = list(directory.rglob('*'))
    require(all(not path.is_symlink() for path in paths), 'Captured source contains a symlink')
    observed = {str(path.relative_to(directory)) for path in paths if path.is_file()}
    require(observed == set(records), 'Captured source inventory differs')
    for name, path in expected.items():
        row = records[name]
        require(row['path'] == str(path), 'Build source path differs: ' + name)
        require((directory / name).read_bytes() == read_receipt(row),
                'Captured source bytes differ: ' + name)
    return records


def compiler_arguments(args):
    result = {}
    for name in COMPILERS:
        value = getattr(args, name.replace('-', '_'), None)
        require(value is not None, 'Missing compiler argument: ' + name)
        result[name] = str(Path(value).resolve())
    return result


def compiler_bindings(arguments, original):
    require(set(arguments) == set(COMPILERS) == set(COMPILER_KEYS),
            'Compiler argument inventory differs')
    bindings = {}
    for name in COMPILERS:
        value = arguments[name]
        require(type(value) is str and value == str(Path(value).resolve()),
                'Compiler argument is not a canonical path: ' + name)
        key = COMPILER_KEYS[name]
        row = (original['timer']['compilers']['irq'] if key == 'irq'
               else original['compiler_identities'][key])
        expected = Path(value) if key == 'core' else Path(value) / 'compiler-rebuilt-2'
        require(row['path'] == str(expected), 'Compiler argument and actual producer differ: ' + name)
        read_receipt(row)
        bindings[name] = row
    return bindings


def read_children(report):
    output = Path(report['output']).resolve()
    require(str(output) == report['output'], 'Build output is not canonical')
    require(set(report['children']) == set(CHILDREN), 'Child report inventory differs')
    documents = {}
    for name, relative in CHILDREN.items():
        row = report['children'][name]
        expected = output / relative
        require(expected.resolve() == expected and row['path'] == str(expected),
                'Child report is outside its assigned output: ' + name)
        document = selection._read_json(read_receipt(row))
        if name != 'selection':
            require(document.get('output') == str(expected.parent),
                    'Child document refers to another build output: ' + name)
        documents[name] = document
    return documents


def verify(report):
    require(report.get('schema') == SCHEMA and report.get('status') == 'BUILT',
            'Expected a completed source-build report')
    require(report.get('stage') == 'complete', 'Source build did not finish')
    for name in FALSE_CLAIMS:
        require(report.get(name) is False, 'Unsupported qualification claim: ' + name)
    for name, value in {'guest_executions': 0, 'preserved_object_count': 101,
                        'appended_object_count': 1, 'linked_object_count': 102,
                        'candidate_compile_runs': 2}.items():
        selection._integer(report.get(name), value, name)
    require(report.get('full_linux_acceptance') == 'HOLD', 'Whole Linux acceptance differs')
    require(report.get('built_from_source') is True, 'Fresh producer chain is not recorded')
    require(report.get('all_sources_and_children_reread') is True,
            'Complete source and child readback is not recorded')
    require([row.get('name') for row in report.get('stages', [])] ==
            ['native101', 'candidate', 'selection', 'image'] and
            all(row.get('status') == 'PASS' for row in report['stages']),
            'The complete producer sequence did not finish')
    same(identity(__file__), report['validator'], 'Source-build validator changed')
    same(identity(Path(sys.executable).resolve()), report['python'], 'Python executable changed')
    sources = verify_sources(report)
    children = read_children(report)
    original, proposed, chosen, image = (children[name] for name in CHILDREN)
    rows = report['children']
    same(image['inputs'], {'original': rows['native'], 'selection': rows['selection']},
         'Image does not use this build native and selection reports')
    same(chosen['reports']['candidate'], rows['candidate'], 'Selection uses another caller build')
    for key, field in (('original', 'preserved_vm_runtime_report'),
                       ('ordinary', 'usercopy_providers_report'),
                       ('transfer', 'usercopy_transfer_report')):
        same(chosen['reports'][key], original[field], 'Selection ancestry differs: ' + key)
    require(original['linked_object_count'] == 101 and
            image['inventory']['object_paths'] == original['object_paths'] +
            [proposed['compile']['object']['path']], 'Final native inventory differs')
    same(image['inventory']['object_sha256'],
         original['object_sha256'] + [proposed['compile']['object']['sha256']],
         'Final native input bytes differ')
    selection._integer(proposed['identical_native_compiles'], 2, 'candidate compile runs')
    same(report['compiler_bindings'], compiler_bindings(report['compiler_arguments'], original),
         'Compiler producer bindings differ')
    for name, row in image['source_inputs'].items():
        require(name in sources and sources[name] == row, 'Image source absent from build closure: ' + name)
    # Preserve the original 101-object verifier and the complete 102-object,
    # observer, metadata and current callback/stack proofs without substitution.
    # Keep the image, but release the other decoded children and their aliases.
    del children, original, proposed, chosen
    current.verify(image)
    same(report['image'], image['image'], 'Published ELF32 image differs')
    same(report['linked'], image['linked'], 'Published ELF64 image differs')
    verify_sources(report)
    for row in rows.values():
        read_receipt(row)
    return report


def build(output, args):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='BUILDING', stage='capture', output=str(output),
                  full_linux_acceptance='HOLD', guest_executions=0,
                  children={}, **dict.fromkeys(FALSE_CLAIMS, False))
    journal = []

    def save():
        report['stages'] = journal
        write_json(output / 'report.json', report)

    def stage(name, operation):
        report['stage'] = name
        entry = dict(name=name, status='RUNNING', started_unix=time.time())
        journal.append(entry)
        save()
        started = time.monotonic()
        try:
            result = operation()
            entry.update(status='PASS', seconds=time.monotonic() - started)
            return result
        except BaseException as error:
            entry.update(status='FAIL', seconds=time.monotonic() - started, error=repr(error))
            raise
        finally:
            save()

    try:
        arguments = compiler_arguments(args)
        report.update(compiler_arguments=arguments, validator=identity(__file__),
                      python=identity(Path(sys.executable).resolve()),
                      source_inputs=capture_sources(output))
        save()
        normalized = argparse.Namespace(**{name.replace('-', '_'): Path(value)
                                         for name, value in arguments.items()})
        original = stage('native101', lambda: native.build(output / 'native101', normalized))
        report['children']['native'] = identity(output / CHILDREN['native'])
        report['compiler_bindings'] = compiler_bindings(arguments, original)
        verify_sources(report)
        stage('candidate', lambda: candidate.build(
            output / 'candidate', normalized.user_views_compiler_dir))
        report['children']['candidate'] = identity(output / CHILDREN['candidate'])
        chosen = stage('selection', lambda: selection.inspect_reports(
            original['preserved_vm_runtime_report']['path'],
            report['children']['candidate']['path'],
            original['usercopy_providers_report']['path'],
            original['usercopy_transfer_report']['path']))
        write_json(output / CHILDREN['selection'], chosen)
        report['children']['selection'] = identity(output / CHILDREN['selection'])
        # The image stage independently rereads both pinned reports.
        del original, chosen
        image = stage('image', lambda: current.build(
            output / 'image', report['children']['native']['path'],
            report['children']['selection']['path']))
        report['children']['image'] = identity(output / CHILDREN['image'])
        report.update(status='BUILT', stage='complete', built_from_source=True,
                      all_sources_and_children_reread=True,
                      preserved_object_count=101, appended_object_count=1,
                      linked_object_count=102, candidate_compile_runs=2,
                      linked=image['linked'], image=image['image'])
        del image
        verify(report)
        return report
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), all_sources_and_children_reread=False)
        raise
    finally:
        save()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in COMPILERS:
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args(argv)
    supplied = [getattr(args, name.replace('-', '_')) for name in COMPILERS]
    if args.verify_only:
        if args.output is not None or any(value is not None for value in supplied):
            parser.error('--verify-only cannot be combined with build arguments')
        path = args.verify_only.resolve()
        raw = path.read_bytes()
        report = selection._read_json(raw)
        require(path == Path(report['output']) / 'report.json', 'Saved report output differs')
        verify(report)
        require(path.read_bytes() == raw, 'Saved build report changed during verification')
        print(json.dumps(dict(status='VERIFIED', report=current.link._receipt(path, raw),
                              runtime_qualified=False, guest_executions=0, image=report['image']),
                         sort_keys=True))
        return
    if args.output is None or any(value is None for value in supplied):
        parser.error('building requires --output and all thirteen compiler arguments')
    report = build(args.output, args)
    print(json.dumps(dict(status=report['status'], runtime_qualified=False,
                          guest_executions=0, image=report['image']), sort_keys=True))


if __name__ == '__main__':
    main()

