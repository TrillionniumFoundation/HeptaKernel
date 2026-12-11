#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce the isolated privileged-view compiler from locked native HIA."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootstrap_hia_kernel as kernel
import bootstrap_hia_link_views as views
import bootstrap_hia_link_subviews as subviews
import hia_kernel_views_overlay as overlay
import kernel_views_contract as contract
import qualify_hia_kernel_views as qualifier

LOCK = ROOT / 'compatibility/hia-kernel-views-toolchain-lock.json'
OVERLAY = ROOT / 'tools/hia_kernel_views_overlay.py'
CORE_LOCK = ROOT / 'compatibility/hia-toolchain-lock.json'
PRESERVED = ('compatibility/hia-kernel-toolchain-lock.json',
             'compatibility/hia-link-views-toolchain-lock.json',
             'compatibility/hia-link-subviews-toolchain-lock.json',
             'compatibility/hia-usercopy-toolchain-lock.json',
             'compatibility/hia-toolchain-lock.json')
CODE_INPUTS = (
    'tools/bootstrap_hia_kernel_views.py', 'tools/hia_kernel_views_overlay.py',
    'tools/kernel_views_contract.py', 'tools/qualify_hia_kernel_views.py',
    'tools/bootstrap_hia_kernel.py', 'tools/bootstrap_hia_link_views.py',
    'tools/bootstrap_hia_link_subviews.py', 'tools/bootstrap_hia_link_scalar.py',
    'tools/hia_link_scalar_overlay.py', 'tools/hia_link_views_overlay.py',
    'tools/hia_link_subviews_overlay.py', 'tools/hia_view_prelink24.py',
    'tests/hia_link_scalar_support.py', 'tests/hia_link_views_support.py',
    'tests/test_hia_link_scalar.py',
)
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def input_paths():
    """One canonical closure, independent of whichever caller imports us."""
    paths = {*(ROOT / name for name in CODE_INPUTS), contract.SOURCE, contract.HELPER_SOURCE,
             *(ROOT / path for path in PRESERVED),
             *(ROOT / path for _, path, _ in qualifier.OLD_SOURCES),
             ROOT / 'src/hia_view_prelink.hepta', ROOT / 'src/hia_view_prelink24.hepta',
             ROOT / 'compatibility/hia-view-prelink24-lock.json',
             ROOT / 'tools/hia_link_scalar_overlay.py', ROOT / 'tools/hia_link_views_overlay.py',
             ROOT / 'tools/hia_link_subviews_overlay.py'}
    prelink = json.loads((ROOT / 'compatibility/hia-view-prelink24-lock.json').read_bytes())
    paths.update(ROOT / name for name in prelink['preserved_inputs'])
    return sorted(paths)


def identities():
    return {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in input_paths()}


def identity_digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())


def validate_compiler(directory):
    directory = Path(directory).resolve()
    lock_bytes = LOCK.read_bytes()
    lock = json.loads(lock_bytes)
    report_bytes = (directory / 'report.json').read_bytes()
    report = json.loads(report_bytes)
    assert lock['schema'] == 'heptakernel.hia-kernel-views-toolchain-lock.v1'
    assert report['status'] == 'PASS' and report['released'] is True
    frozen = identities()
    assert report['source_inputs'] == frozen
    assert report['source_inputs_sha256'] == lock['source_inputs_sha256'] == identity_digest(frozen)
    assert lock['qualification_script_sha256'] == frozen[str(Path(__file__).resolve().relative_to(ROOT))]
    assert lock['preserved_inputs'] == {name: sha((ROOT / name).read_bytes()) for name in PRESERVED}
    assert report['native_successor_rebuilds'] == 3 and report['all_four_native_executables_byte_identical']
    assert report['compiler_sha256'] == lock['compiler_sha256']
    for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
        raw = (directory / name).read_bytes()
        assert sha(raw) == lock['compiler_sha256'] and len(raw) == lock['compiler_bytes']
    for name, field in (('candidate/candidate-seed.hepta', 'seed_source_sha256'),
                        ('candidate/candidate-self.hepta', 'compiler_source_sha256')):
        assert sha((directory / name).read_bytes()) == lock[field]
    assert contract.source_binding()['source_sha256'] == lock['coordinator_source_sha256']
    subject = contract.inspect_object((directory / 'qualification/coordinator.o').read_bytes())
    assert subject['object_sha256'] == lock['coordinator_object_sha256']
    assert subject['text_sha256'] == lock['coordinator_text_sha256']
    assert report['qualification']['coordinator'] == subject
    assert report['qualification']['status'] == 'PASS'
    assert report['qualification']['compiler_source_refusals'] == 29
    assert {name: row['object_sha256'] for name, row in report['qualification']['old_profile_objects'].items()} == lock['old_profile_objects']
    return dict(directory=str(directory), compiler_sha256=lock['compiler_sha256'],
                compiler_source_sha256=lock['compiler_source_sha256'],
                source_inputs_sha256=lock['source_inputs_sha256'], lock_sha256=sha(lock_bytes),
                report_sha256=sha(report_bytes), coordinator_object_sha256=subject['object_sha256'],
                coordinator_source_sha256=lock['coordinator_source_sha256'],
                metadata_section=contract.SECTION, contract=contract.CONTRACT,
                ordinary_profile_locks_unchanged=True)


def tool_identity(path):
    path = Path(path).resolve()
    return dict(path=str(path), sha256=sha(path.read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('root', 'kernel-compiler-dir', 'views-compiler-dir', 'subviews-compiler-dir',
                 'core-compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--candidate', action='store_true',
                        help='development: emit a proposed release lock without changing repository locks')
    args = parser.parse_args()
    for name in ('root', 'kernel_compiler_dir', 'views_compiler_dir', 'subviews_compiler_dir', 'core_compiler', 'output'):
        setattr(args, name, getattr(args, name).resolve())
    output = args.output
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.hia-kernel-views-bootstrap.v1', status='FAIL',
                  released=not args.candidate, full_linux_acceptance='HOLD',
                  new_external_seed=False, new_python_machine_codegen=False,
                  ordinary_gate_unchanged=True, stages=[])

    def save():
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')

    try:
        upstream = subviews.validate_upstream(args.root)
        qualifications = dict(kernel=kernel.validate_compiler(args.kernel_compiler_dir),
                              views=views.validate_compiler(args.views_compiler_dir),
                              subviews=subviews.validate_compiler(args.subviews_compiler_dir))
        assert sha(args.core_compiler.read_bytes()) == json.loads(CORE_LOCK.read_bytes())['compiler_sha256']
        producer = args.kernel_compiler_dir / 'compiler-rebuilt-2'
        view_compiler, subview_compiler = (directory / 'compiler-rebuilt-2'
                                         for directory in (args.views_compiler_dir, args.subviews_compiler_dir))
        tools = {name: tool_identity(path) for name, path in (
            ('python', Path(sys.executable)), ('producer', producer), ('views', view_compiler),
            ('subviews', subview_compiler), ('core', args.core_compiler),
            *((name, Path(shutil.which(name))) for name in ('ld', 'nm', 'objdump')))}
        frozen = identities()
        report.update(upstream=upstream, producer_qualifications=qualifications, tools=tools,
                      source_inputs=frozen, source_inputs_sha256=identity_digest(frozen))
        for name, expected in frozen.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            assert sha(target.read_bytes()) == expected
        save()
        authored = subprocess.run([sys.executable, '-I', '-S', '-B', str(OVERLAY), '--root', str(args.root),
                                   '--output', str(output / 'candidate')], capture_output=True, timeout=120)
        (output / 'authoring.stdout').write_bytes(authored.stdout)
        (output / 'authoring.stderr').write_bytes(authored.stderr)
        assert authored.returncode == 0, authored.stderr.decode(errors='replace')
        shape = json.loads((output / 'candidate/authoring-report.json').read_text())
        assert shape['functions'] <= 192 and shape['blocks'] <= 2048 and shape['instructions'] <= 10000
        report['authoring_shape'] = {key: shape[key] for key in ('functions', 'blocks', 'instructions', 'source_bytes')}
        seed = (output / 'candidate/candidate-seed.hepta').read_bytes()
        successor = (output / 'candidate/candidate-self.hepta').read_bytes()
        assert seed.split(b'\n', 1)[1] == successor.split(b'\n', 1)[1]
        compiler = producer
        expected = None
        for index, name in enumerate(('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2')):
            source = seed if index == 0 else successor
            process = subprocess.run([str(compiler)], input=source, env={'PATH': ''}, capture_output=True, timeout=240)
            (output / (name + '.stderr')).write_bytes(process.stderr)
            assert process.returncode == 0 and process.stdout.startswith(b'\x7fELF')
            observed = sha(process.stdout)
            assert expected is None or observed == expected, ('native successor changed', name)
            expected = observed
            row = dict(name=name, producer_sha256=sha(compiler.read_bytes()), source_sha256=sha(source),
                       exit=process.returncode, bytes=len(process.stdout), sha256=observed, empty_path=True)
            compiler = output / name
            compiler.write_bytes(process.stdout)
            compiler.chmod(0o755)
            report['stages'].append(row)
            print(json.dumps(row), flush=True)
            save()
        qualification = qualifier.qualify(output / 'qualification', compiler, producer,
                                           view_compiler, subview_compiler, args.core_compiler)
        report['qualification'] = qualification
        assert qualification['status'] == 'PASS'
        candidate_lock = dict(
            schema='heptakernel.hia-kernel-views-toolchain-lock.v1',
            profile=overlay.PROFILE, compiler_source_profile=overlay.COMPILER_PROFILE,
            compiler='compiler-rebuilt-2', compiler_source='candidate/candidate-self.hepta',
            compiler_sha256=expected, compiler_bytes=compiler.stat().st_size,
            compiler_source_sha256=sha(successor), seed_source_sha256=sha(seed),
            source_inputs_sha256=identity_digest(frozen),
            qualification_script='tools/bootstrap_hia_kernel_views.py',
            qualification_script_sha256=frozen['tools/bootstrap_hia_kernel_views.py'],
            preserved_inputs={name: frozen[name] for name in PRESERVED},
            core_authoring_commit=upstream['commit'], native_producer_sha256=tools['producer']['sha256'],
            native_successor_rebuilds=3, empty_path_compiles=4,
            compiler_source_limits=dict(functions=192, blocks=2048, instructions=10000),
            metadata_section=contract.SECTION, metadata_magic=contract.MAGIC.decode(), metadata_contract=2,
            coordinator_source='src/x86_vfs_usercopy_coordinator.hepta',
            coordinator_source_sha256=qualification['source_binding']['source_sha256'],
            coordinator_object_sha256=qualification['coordinator']['object_sha256'],
            coordinator_text_sha256=qualification['coordinator']['text_sha256'],
            privileged_import='native_usercopy(u64,mutbuf,u64)->u64 effects(privilege,read,write,trap)',
            arbitrary_privileged_imports_supported=False, ordinary_privilege_promotion_allowed=False,
            raw_usercopy_object_unchanged=True, no_new_pointer_or_hardware_operations=True,
            ordinary_gate_unchanged=True, alloc_allowed=False, guest_executions=0,
            old_profile_objects={name: row['object_sha256'] for name, row in qualification['old_profile_objects'].items()},
            general_task_ownership_proved=False, full_linux_acceptance='HOLD')
        (output / 'candidate-lock.json').write_text(json.dumps(candidate_lock, indent=2, sort_keys=True) + '\n')
        if not args.candidate:
            assert json.loads(LOCK.read_bytes()) == candidate_lock, 'release lock differs from reproduced candidate'
        assert frozen == identities()
        assert tools == {name: tool_identity(row['path']) for name, row in tools.items()}
        assert upstream == subviews.validate_upstream(args.root)
        assert qualifications == dict(kernel=kernel.validate_compiler(args.kernel_compiler_dir),
                                      views=views.validate_compiler(args.views_compiler_dir),
                                      subviews=subviews.validate_compiler(args.subviews_compiler_dir))
        report.update(status='PASS', compiler_sha256=expected, native_successor_rebuilds=3,
                      all_four_native_executables_byte_identical=True,
                      source_and_producer_reread_unchanged=True)
        print(json.dumps(dict(status='PASS', released=not args.candidate, compiler_sha256=expected,
                              compiler_refusals=qualification['compiler_source_refusals'],
                              old_profiles_byte_identical=6)), flush=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    if not args.candidate:
        validate_compiler(output)


if __name__ == '__main__':
    main()
