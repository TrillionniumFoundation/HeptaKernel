#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce and qualify the isolated compact ordinary borrowed-view compiler."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Compact bootstrap requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootstrap_hia_kernel as kernel
import bootstrap_hia_link_disjoint as disjoint
import hia_compact_overlay as overlay
import compact_frames as frames
import test_hia_compact as qualifier

LOCK = ROOT / 'compatibility/hia-compact/toolchain-lock.json'
CORE_LOCK = ROOT / 'compatibility/hia-toolchain-lock.json'
PRESERVED_ROOT_LOCKS = tuple('compatibility/' + name for name in (
    'hia-toolchain-lock.json', 'hia-kernel-toolchain-lock.json',
    'hia-link-scalar-toolchain-lock.json', 'hia-link-views-toolchain-lock.json',
    'hia-link-subviews-toolchain-lock.json', 'hia-link-disjoint-toolchain-lock.json',
    'hia-kernel-views-toolchain-lock.json', 'hia-kernel-rf-toolchain-lock.json',
    'hia-usercopy-toolchain-lock.json', 'hia-user-frame-toolchain-lock.json',
    'hia-syscall-capture-toolchain-lock.json', 'hia-irq-user-toolchain-lock.json',
    'hia-pf-user-toolchain-lock.json', 'qemu-pf-rsvd-toolchain-lock.json',
    'hia-vm-views-toolchain-lock.json', 'hia-user-views-toolchain-lock.json'))
PRESERVED = (*PRESERVED_ROOT_LOCKS, 'compatibility/hia-anoncall/toolchain-lock.json')
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def input_paths():
    """Static local code closure and explicit immutable qualification inputs."""
    seen, pending = set(), [Path(__file__).resolve(), Path(overlay.__file__).resolve(),
                           Path(frames.__file__).resolve(), Path(qualifier.__file__).resolve()]
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module, *(node.module + '.' + alias.name for alias in node.names)]
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / suffix, ROOT / 'tools' / suffix, ROOT / 'tests' / suffix):
                    if candidate.is_file():
                        pending.append(candidate)
    seen.update(disjoint.input_paths())
    seen.update(ROOT / name for name in PRESERVED)
    seen.update(ROOT / relative for _, relative, _ in qualifier.OLD_SOURCES)
    seen.update(ROOT / name for name in ('src/hia_view_prelink.hepta', 'src/hia_view_prelink24.hepta',
                                        'compatibility/hia-view-prelink24-lock.json'))
    gate = json.loads((ROOT / 'compatibility/hia-view-prelink24-lock.json').read_bytes())
    seen.update(ROOT / name for name in gate['preserved_inputs'])
    assert LOCK not in seen and len(PRESERVED_ROOT_LOCKS) == 16
    assert not any(path.name == 'disk_init_import_start.hepta' for path in seen)
    return sorted(seen)


def identities():
    return {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in input_paths()}


def identity_digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())


def identity(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def artifacts(directory):
    excluded = {directory / 'report.json', directory / 'candidate-lock.json'}
    return {str(path.relative_to(directory)): dict(bytes=path.stat().st_size, sha256=sha(path.read_bytes()))
            for path in sorted(directory.rglob('*')) if path.is_file() and path not in excluded}


def dirty_summary(value):
    return {key: value[key] for key in ('native_compiler_entry_calls', 'subject_target_calls',
        'mismatches', 'new_and_old_modes_share_dirty_workspace', 'exact_page_guards_checked')}


def qualification_summary(q):
    """Keep native observations while excluding ASLR addresses and trace hashes."""
    assert q['status'] == 'PASS' and q['native_subject_calls'] == 204
    assert q['actual_privileged_executions'] == q['guest_executions'] == q['mutated_subject_executions'] == 0
    controls = []
    for row in q['compiler_controls']:
        selected = {key: value for key, value in row.items() if key != 'dirty_workspace'}
        if 'dirty_workspace' in row:
            selected['dirty_workspace'] = dirty_summary(row['dirty_workspace'])
        controls.append(selected)
    transport = {key: value for key, value in q['transport'].items() if key != 'observations_sha256'}
    return dict(native_frames=q['native_frames'], source_refusals=q['source_refusals'],
        new_restrictions_predecessor_acceptance=q['new_restrictions_predecessor_acceptance'],
        old_profile_objects=q['old_profile_objects'], old_disjoint_self_rebuild=q['old_disjoint_self_rebuild'],
        capacity_cases=q['capacity_cases'], original_provider=q['original_provider'],
        native_gate=q['native_gate'], gate_observations=q['gate_observations'],
        metadata_controls=q['metadata_controls'], transport=transport,
        compiler_entry=q['compiler_entry'], dirty_workspace=dirty_summary(q['dirty_workspace']),
        compiler_controls=controls, native_subject_calls=204, compiler_entry_calls=24,
        compiler_source_refusals=q['compiler_source_refusals'], static_native_metadata_refusals=6,
        native_compiler_defect_controls=7, static_emitted_layout_controls=4,
        native_admission_controls=2, native_dirty_mode_controls=1,
        old_profile_objects_byte_identical=True, old_capacities_unchanged=True,
        all_loaded_text_reread=True, ordinary_native_gate_unchanged=True,
        mutated_subject_executions=0, actual_privileged_executions=0, guest_executions=0)


def validate_compiler(directory):
    directory = Path(directory).resolve()
    lock_raw = LOCK.read_bytes(); lock = json.loads(lock_raw)
    report_raw = (directory / 'report.json').read_bytes(); report = json.loads(report_raw)
    assert lock['schema'] == 'heptakernel.hia-compact-toolchain-lock.v1'
    assert report['schema'] == 'heptakernel.hia-compact-bootstrap.v1'
    assert report['status'] == 'PASS' and report['released'] is True
    assert lock['profile'] == overlay.PROFILE and lock['compiler_profile'] == overlay.COMPILER_PROFILE
    assert lock['metadata'] == dict(section='.hia.abi', magic='HIALVW01', contract=1)
    assert lock['compact_layout'] == dict(maximum_values=4, maximum_scalar_results=1,
        scratch_bytes=80, private_result_offset=64, export_result_bytes=16, mode_flag_offset=744)
    assert lock['instruction_limits'] == dict(old_payload=8192, new_payload=8192,
                                              old_compiler=10000, new_compiler=10000)
    frozen = identities()
    assert report['source_inputs'] == frozen
    assert lock['source_inputs_sha256'] == report['source_inputs_sha256'] == identity_digest(frozen)
    assert lock['preserved_inputs'] == {name: frozen[name] for name in PRESERVED}
    assert report['old_profile_locks_unchanged'] and report['source_and_producers_reread_unchanged']
    assert report['native_successor_rebuilds'] == 3 and report['all_four_native_executables_byte_identical']
    assert json.loads((directory / 'candidate-lock.json').read_bytes()) == lock
    for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
        raw = (directory / name).read_bytes()
        assert sha(raw) == lock['compiler_sha256'] and len(raw) == lock['compiler_bytes']
    seed = (directory / 'candidate/candidate-seed.hepta').read_bytes()
    successor = (directory / 'candidate/candidate-self.hepta').read_bytes()
    assert seed.split(b'\n', 1)[1] == successor.split(b'\n', 1)[1]
    assert seed.split(b'\n', 1)[0] == b'hia-asm.v1 hepta.hia.disjoint-compiler.v1 selfhost_exec'
    assert successor.split(b'\n', 1)[0] == ('hia-asm.v1 ' + overlay.COMPILER_PROFILE + ' selfhost_exec').encode()
    assert sha(seed) == lock['seed_source_sha256'] and sha(successor) == lock['compiler_source_sha256']
    assert report['compiler_sha256'] == lock['compiler_sha256']
    assert report['authoring_shape'] == lock['authoring_shape']
    assert report['private_layout'] == lock['private_layout'] and report['private_layout_unchanged']
    q = json.loads((directory / 'qualification/report.json').read_bytes())
    assert q == report['qualification']
    stable = qualification_summary(q)
    assert stable == lock['qualification']
    assert identity_digest(stable) == lock['qualification_sha256'] == report['qualification_sha256']
    assert report['artifacts'] == artifacts(directory)
    assert {name: identity(row['path']) for name, row in report['tools'].items()} == report['tools']
    assert LOCK.read_bytes() == lock_raw and (directory / 'report.json').read_bytes() == report_raw
    assert identities() == frozen
    return dict(directory=str(directory), compiler_sha256=lock['compiler_sha256'],
        compiler_source_sha256=lock['compiler_source_sha256'], lock_sha256=sha(lock_raw),
        report_sha256=sha(report_raw), qualification_sha256=lock['qualification_sha256'],
        native_successor_rebuilds=3, released=True, maximum_values=4,
        maximum_scalar_results=1, ordinary_metadata_contract=1)


def compile_stage(compiler, source, target):
    compiler, target = Path(compiler), Path(target)
    process = subprocess.run([str(compiler)], input=source, env={'PATH': ''},
                             capture_output=True, timeout=300)
    target.with_name(target.name + '.stderr').write_bytes(process.stderr)
    target.write_bytes(process.stdout)
    row = dict(name=target.name, producer_sha256=sha(compiler.read_bytes()),
        source_sha256=sha(source), exit=process.returncode, bytes=len(process.stdout),
        sha256=sha(process.stdout), empty_path=True)
    assert process.returncode == 0 and process.stdout.startswith(b'\x7fELF'), row
    target.chmod(0o755)
    print(json.dumps(row, sort_keys=True), flush=True)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    names = ('root', 'disjoint-compiler-dir', 'kernel-compiler-dir', 'core-compiler', 'output')
    for name in names:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--candidate', action='store_true', help='write a proposed lock in output only')
    args = parser.parse_args()
    for name in names:
        key = name.replace('-', '_'); setattr(args, key, getattr(args, key).resolve())
    output = args.output; output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.hia-compact-bootstrap.v1', status='FAIL', released=not args.candidate,
        new_external_seed=False, python_machine_codegen=False, ordinary_native_gate_unchanged=True,
        compact_layout_in_old_modes=False, compact_layout_in_self_compiler=False,
        actual_privileged_executions=0, guest_executions=0, full_linux_acceptance='HOLD', stages=[])
    def save():
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    def producers():
        return dict(disjoint=disjoint.validate_compiler(args.disjoint_compiler_dir),
                    kernel=kernel.validate_compiler(args.kernel_compiler_dir))
    try:
        upstream = disjoint.validate_upstream(args.root)
        qualifications = producers()
        assert sha(args.core_compiler.read_bytes()) == json.loads(CORE_LOCK.read_bytes())['compiler_sha256']
        paths = dict(disjoint=args.disjoint_compiler_dir / 'compiler-rebuilt-2',
            disjoint_source=args.disjoint_compiler_dir / 'candidate/candidate-self.hepta',
            kernel=args.kernel_compiler_dir / 'compiler-rebuilt-2', core=args.core_compiler,
            upstream=args.root)
        tools = {name: identity(path) for name, path in paths.items() if name != 'upstream'}
        tools['python'] = identity(sys.executable)
        for name in ('ld', 'nm', 'objdump'):
            tools[name] = identity(shutil.which(name))
        frozen = identities()
        report.update(upstream=upstream, producer_qualifications=qualifications, tools=tools,
                      source_inputs=frozen, source_inputs_sha256=identity_digest(frozen))
        for name, expected in frozen.items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            assert sha(target.read_bytes()) == expected
        save()
        authored = subprocess.run([sys.executable, '-I', '-S', '-B',
            str(ROOT / 'tools/hia_compact_overlay.py'), '--root', str(args.root),
            '--output', str(output / 'candidate')], capture_output=True, timeout=180)
        (output / 'authoring.stdout').write_bytes(authored.stdout)
        (output / 'authoring.stderr').write_bytes(authored.stderr)
        assert authored.returncode == 0, authored.stderr.decode(errors='replace')
        shape = json.loads((output / 'candidate/authoring-report.json').read_bytes())
        old_shape = json.loads((args.disjoint_compiler_dir / 'candidate/authoring-report.json').read_bytes())
        assert shape['compiled_control'] is None and not shape['machine_code_authored_by_python']
        assert shape['functions'] <= 192 and shape['blocks'] <= 2048 and shape['instructions'] <= 10000
        assert shape['private_layout'] == old_shape['private_layout']
        report.update(authoring_shape={key: shape[key] for key in ('functions', 'blocks', 'instructions', 'source_bytes')},
            private_layout=shape['private_layout'], private_layout_unchanged=True)
        seed = (output / 'candidate/candidate-seed.hepta').read_bytes()
        successor = (output / 'candidate/candidate-self.hepta').read_bytes()
        assert seed.split(b'\n', 1)[1] == successor.split(b'\n', 1)[1]
        assert seed.split(b'\n', 1)[0] == b'hia-asm.v1 hepta.hia.disjoint-compiler.v1 selfhost_exec'
        assert successor.split(b'\n', 1)[0] == ('hia-asm.v1 ' + overlay.COMPILER_PROFILE + ' selfhost_exec').encode()
        compiler = paths['disjoint']
        for index, name in enumerate(('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2')):
            target = output / name
            report['stages'].append(compile_stage(compiler, seed if index == 0 else successor, target))
            save(); compiler = target
        compiler_bytes = compiler.read_bytes()
        assert all((output / name).read_bytes() == compiler_bytes for name in
                   ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'))
        report.update(native_successor_rebuilds=3, all_four_native_executables_byte_identical=True,
                      compiler_sha256=sha(compiler_bytes))
        paths.update(compiler=compiler, compiler_source=output / 'candidate/candidate-self.hepta')
        save()
        qualified = qualifier.qualify(output / 'qualification', paths)
        assert qualified['status'] == 'PASS'
        report['qualification'] = qualified
        stable = qualification_summary(qualified)
        candidate = dict(schema='heptakernel.hia-compact-toolchain-lock.v1',
            profile=overlay.PROFILE, compiler_profile=overlay.COMPILER_PROFILE,
            compiler_sha256=sha(compiler_bytes), compiler_bytes=len(compiler_bytes),
            seed_source_sha256=sha(seed), compiler_source_sha256=sha(successor),
            native_producer_sha256=tools['disjoint']['sha256'],
            core_authoring_commit=upstream['commit'], core_authoring_source_sha256=upstream['selfhost_source_sha256'],
            authoring_python_manifest_sha256=upstream['authoring_python_manifest_sha256'],
            authoring_shape=report['authoring_shape'], private_layout=report['private_layout'],
            source_inputs_sha256=identity_digest(frozen), preserved_inputs={name: frozen[name] for name in PRESERVED},
            qualification=stable, qualification_sha256=identity_digest(stable),
            metadata=dict(section='.hia.abi', magic='HIALVW01', contract=1),
            compact_layout=dict(maximum_values=4, maximum_scalar_results=1, scratch_bytes=80,
                private_result_offset=64, export_result_bytes=16, mode_flag_offset=744),
            instruction_limits=dict(old_payload=8192, new_payload=8192, old_compiler=10000, new_compiler=10000),
            native_successor_rebuilds=3, new_external_seed=False, python_machine_codegen=False,
            ordinary_native_gate_unchanged=True, compact_layout_in_old_modes=False,
            compact_layout_in_self_compiler=False, original_provider_rebuilt_by_new_profile=False,
            actual_privileged_executions=0, guest_executions=0, full_linux_acceptance='HOLD')
        (output / 'candidate-lock.json').write_text(json.dumps(candidate, indent=2, sort_keys=True) + '\n')
        if not args.candidate:
            assert json.loads(LOCK.read_bytes()) == candidate, 'compact profile does not reproduce its exact released lock'
        assert identities() == frozen and disjoint.validate_upstream(args.root) == upstream
        assert producers() == qualifications
        assert {name: identity(row['path']) for name, row in tools.items()} == tools
        assert all((output / name).read_bytes() == compiler_bytes for name in
                   ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'))
        report.update(status='PASS', old_profile_locks_unchanged=True,
            source_and_producers_reread_unchanged=True, artifacts=artifacts(output),
            qualification_sha256=identity_digest(stable))
        save()
        print(json.dumps(dict(status='PASS', released=report['released'],
            compiler_sha256=report['compiler_sha256'], qualification_sha256=identity_digest(stable),
            native_subject_calls=qualified['native_subject_calls'], compiler_entry_calls=qualified['compiler_entry_calls'],
            source_inputs=len(frozen)), sort_keys=True), flush=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    if not args.candidate:
        print(json.dumps(validate_compiler(output), sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
