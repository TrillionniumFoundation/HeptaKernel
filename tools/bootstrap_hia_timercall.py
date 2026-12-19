#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce and qualify the isolated exact-terminal timer-start caller compiler."""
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
    raise SystemExit('Timer-call bootstrap requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootstrap_hia_kernel as kernel
import bootstrap_hia_link_views as views
import bootstrap_hia_link_subviews as subviews
import bootstrap_hia_link_disjoint as disjoint
import bootstrap_hia_vm_views as vmviews
import bootstrap_hia_user_views as userviews
import bootstrap_hia_anoncall as anoncall
import bootstrap_hia_bootcall as bootcall
import hia_timercall_overlay as overlay
import timercall_contract as contract
import test_hia_timercall as qualifier

LOCK = ROOT / 'compatibility/hia-timercall/toolchain-lock.json'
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
PRESERVED = ('compatibility/hia-anoncall/toolchain-lock.json', 'compatibility/hia-bootcall/toolchain-lock.json', 'compatibility/hia-compact/toolchain-lock.json', 'compatibility/hia-irq-user-toolchain-lock.json', 'compatibility/hia-kernel-rf-toolchain-lock.json', 'compatibility/hia-kernel-toolchain-lock.json', 'compatibility/hia-kernel-views-toolchain-lock.json', 'compatibility/hia-link-disjoint-toolchain-lock.json', 'compatibility/hia-link-scalar-toolchain-lock.json', 'compatibility/hia-link-subviews-toolchain-lock.json', 'compatibility/hia-link-views-toolchain-lock.json', 'compatibility/hia-pf-user-toolchain-lock.json', 'compatibility/hia-syscall-capture-toolchain-lock.json', 'compatibility/hia-tlscall/toolchain-lock.json', 'compatibility/hia-toolchain-lock.json', 'compatibility/hia-user-frame-toolchain-lock.json', 'compatibility/hia-user-views-toolchain-lock.json', 'compatibility/hia-usercopy-toolchain-lock.json', 'compatibility/hia-vm-views-toolchain-lock.json', 'compatibility/qemu-pf-rsvd-toolchain-lock.json')
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def input_paths():
    """Canonical static local import closure, independent of the importing app."""
    seeds = [Path(__file__).resolve(), Path(overlay.__file__).resolve(),
             Path(contract.__file__).resolve(), Path(qualifier.__file__).resolve()]
    seen, pending = set(), list(seeds)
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
    seen.update(anoncall.input_paths())
    seen.update(bootcall.input_paths())
    seen.update(ROOT / name for name in PRESERVED)
    seen.update(ROOT / row[1] for row in qualifier.TERMINALS.values())
    seen.add(ROOT / 'compatibility/disk-init-timer-abi.json')
    seen.add(ROOT / 'tests/fixtures/hia_timercall_probe.hepta')
    seen.update(ROOT / path for _, path, _ in qualifier.OLD_SOURCES)
    seen.update(ROOT / path for path in ('compatibility/disk-init-anon-privileged-abi.json',
        'src/disk_init_anon_publish.hepta', 'src/disk_init_anon_zero.hepta',
        'src/disk_init_vm_frame.hepta', 'compatibility/disk-init-vm-frame-abi.json',
        'src/hia_view_prelink.hepta', 'src/hia_view_prelink24.hepta',
        'compatibility/hia-view-prelink24-lock.json',
        'tools/hia_kernel_views_overlay.py', 'tools/bootstrap_hia_kernel_views.py'))
    gate = json.loads((ROOT / 'compatibility/hia-view-prelink24-lock.json').read_bytes())
    seen.update(ROOT / path for path in gate['preserved_inputs'])
    assert len(PRESERVED_ROOT_LOCKS) == 16 and len(PRESERVED) == 20
    assert LOCK not in seen
    return sorted(seen)


def identities():
    return {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in input_paths()}


def identity_digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())


def tool_identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def compile_stage(compiler, source, target):
    """Run an unmodified native producer; retain its exact output and errors."""
    compiler, target = Path(compiler), Path(target)
    result = subprocess.run([str(compiler)], input=source, env={'PATH': ''},
                            capture_output=True, timeout=300)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.with_name(target.name + '.stderr').write_bytes(result.stderr)
    target.write_bytes(result.stdout)
    row = dict(name=target.name, producer_sha256=sha(compiler.read_bytes()),
               source_sha256=sha(source), exit=result.returncode,
               bytes=len(result.stdout), sha256=sha(result.stdout), empty_path=True)
    assert result.returncode == 0 and result.stdout.startswith(b'\x7fELF'), row
    target.chmod(0o755)
    print(json.dumps(row, sort_keys=True), flush=True)
    return row


def artifacts(directory):
    excluded = {directory / 'report.json', directory / 'candidate-lock.json'}
    return {str(path.relative_to(directory)): dict(bytes=path.stat().st_size, sha256=sha(path.read_bytes()))
            for path in sorted(directory.rglob('*')) if path.is_file() and path not in excluded}


def qualification_summary(q):
    """Stable compiler evidence; hardware timer activation is qualified separately."""
    assert q['status'] == 'PASS' and q['actual_privileged_terminal_calls'] == q['guest_executions'] == 0
    return dict(probe=q['probe'], terminal_source_binding=q['terminal_source_binding'],
        source_refusals=q['source_refusals'], capacity_cases=q['capacity_cases'],
        effect_orders=q['effect_orders'], metadata_controls=q['metadata_controls'],
        actual_terminal_static_link=q['actual_terminal_static_link'],
        released_anoncall_probe=q['released_anoncall_probe'],
        released_bootcall_probe=q['released_bootcall_probe'],
        old_profile_objects={name: row['object_sha256'] for name, row in q['old_profile_objects'].items()},
        old_disjoint_self_rebuild=q['old_disjoint_self_rebuild']['output_sha256'],
        transport=q['transport'], gate_observations=[{k: row[k] for k in ('name','code','input_sha256','output_sha256')}
            for row in q['gate_observations']],
        compiler_source_refusals=q['compiler_source_refusals'], capacity_refusals=q['capacity_refusals'],
        old_profile_objects_byte_identical=q['old_profile_objects_byte_identical'],
        actual_privileged_terminal_calls=0, unified_mixed_gate_qualified=False)


def validate_compiler(directory):
    directory = Path(directory).resolve()
    lock_bytes = LOCK.read_bytes(); lock = json.loads(lock_bytes)
    report_bytes = (directory / 'report.json').read_bytes(); report = json.loads(report_bytes)
    assert lock['schema'] == 'heptakernel.hia-timercall-toolchain-lock.v1'
    assert report['schema'] == 'heptakernel.hia-timercall-bootstrap.v1'
    assert report['status'] == 'PASS' and report['released'] is True
    assert lock['profile'] == overlay.PROFILE and lock['compiler_profile'] == overlay.COMPILER_PROFILE
    assert lock['metadata'] == dict(section=contract.SECTION, magic=contract.MAGIC.decode(), contract=contract.CONTRACT)
    assert lock['privileged_imports'] == {
        name: dict(parameters=list(types), result=overlay.PRIVILEGED_RESULTS[name], effects=overlay.PRIVILEGED_EFFECTS[name], scalar_words=len(types))
        for name, types in overlay.PRIVILEGED_IMPORTS.items()}
    assert lock['instruction_limits'] == dict(old_payload=8192, new_payload=8192,
                                             old_compiler=10000, released_anoncall_compiler=10240,
                                             new_compiler=overlay.COMPILER_INSTRUCTIONS)
    assert report['old_profile_locks_unchanged']
    assert json.loads((directory / 'candidate-lock.json').read_bytes()) == lock
    frozen = identities()
    assert report['source_inputs'] == frozen
    assert report['source_inputs_sha256'] == lock['source_inputs_sha256'] == identity_digest(frozen)
    assert lock['preserved_inputs'] == {name: frozen[name] for name in PRESERVED}
    assert report['source_and_producers_reread_unchanged']
    assert report['native_successor_rebuilds'] == 3 and report['all_four_native_executables_byte_identical']
    assert report['bridge_successor_rebuilds'] == 1 and report['both_bridge_executables_byte_identical']
    for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
        raw = (directory / name).read_bytes()
        assert sha(raw) == lock['compiler_sha256'] and len(raw) == lock['compiler_bytes']
    for name in ('compiler-seed', 'compiler-rebuilt'):
        raw = (directory / 'bridge' / name).read_bytes()
        assert sha(raw) == lock['bridge_compiler_sha256'] and len(raw) == lock['bridge_compiler_bytes']
    for relative, key in (('bridge/candidate/candidate-seed.hepta', 'bridge_seed_sha256'),
                          ('bridge/candidate/candidate-self.hepta', 'bridge_source_sha256'),
                          ('candidate/candidate-self.hepta', 'compiler_source_sha256')):
        assert sha((directory / relative).read_bytes()) == lock[key]
    assert report['authoring_shape'] == lock['authoring_shape']
    assert report['bridge_authoring_shape'] == lock['bridge_authoring_shape']
    assert report['compiler_sha256'] == lock['compiler_sha256']
    assert report['private_layout_unchanged'] and report['private_layout'] == lock['private_layout']
    assert len(report['bridge_stages']) == 2 and len(report['stages']) == 4
    for index, row in enumerate(report['bridge_stages']):
        assert row['exit'] == 0 and row['empty_path']
        assert row['sha256'] == lock['bridge_compiler_sha256']
        assert row['producer_sha256'] == (lock['native_producer_sha256'] if index == 0 else lock['bridge_compiler_sha256'])
        assert row['source_sha256'] == lock['bridge_seed_sha256' if index == 0 else 'bridge_source_sha256']
    for index, row in enumerate(report['stages']):
        assert row['exit'] == 0 and row['empty_path'] and row['sha256'] == lock['compiler_sha256']
        assert row['producer_sha256'] == (lock['bridge_compiler_sha256'] if index == 0 else lock['compiler_sha256'])
        assert row['source_sha256'] == lock['compiler_source_sha256']
    q = report['qualification']
    observed = contract.inspect_object((directory / 'qualification/probe.o').read_bytes(),
                                       imports=qualifier.IMPORTS, exports=qualifier.EXPORTS)
    assert observed == q['probe']
    assert qualification_summary(q) == lock['qualification']
    assert identity_digest(qualification_summary(q)) == lock['qualification_sha256']
    assert qualifier.terminal_source_binding() == q['terminal_source_binding']
    for name, expected in frozen.items():
        assert sha((directory / 'inputs' / name).read_bytes()) == expected
    assert artifacts(directory) == report['artifacts']
    assert not report['new_external_seed'] and not report['python_machine_codegen']
    assert not report['unified_mixed_gate_qualified'] and report['guest_executions'] == 0
    return dict(directory=str(directory), compiler_sha256=lock['compiler_sha256'],
                compiler_source_sha256=lock['compiler_source_sha256'],
                source_inputs_sha256=lock['source_inputs_sha256'], lock_sha256=sha(lock_bytes),
                report_sha256=sha(report_bytes), metadata_section=contract.SECTION,
                metadata_magic=contract.MAGIC.decode(), metadata_contract=contract.CONTRACT,
                exact_privileged_imports=lock['privileged_imports'], old_profile_locks_unchanged=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    names = ('root', 'kernel-compiler-dir', 'views-compiler-dir', 'subviews-compiler-dir',
             'disjoint-compiler-dir', 'vm-views-compiler-dir', 'user-views-compiler-dir',
             'anoncall-compiler-dir', 'bootcall-compiler-dir', 'core-compiler', 'output')
    for name in names:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--candidate', action='store_true',
                        help='write a proposed lock into the new output only')
    args = parser.parse_args()
    for name in names:
        key = name.replace('-', '_'); setattr(args, key, getattr(args, key).resolve())
    output = args.output; output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.hia-timercall-bootstrap.v1', status='FAIL',
                  released=not args.candidate, new_external_seed=False,
                  python_machine_codegen=False, ordinary_native_gate_unchanged=True,
                  unified_mixed_gate_qualified=False, guest_executions=0,
                  full_linux_acceptance='HOLD', bridge_stages=[], stages=[])
    def save():
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    def producer_qualifications():
        return dict(kernel=kernel.validate_compiler(args.kernel_compiler_dir),
                    views=views.validate_compiler(args.views_compiler_dir),
                    subviews=subviews.validate_compiler(args.subviews_compiler_dir),
                    disjoint=disjoint.validate_compiler(args.disjoint_compiler_dir),
                    vmviews=vmviews.validate_compiler(args.vm_views_compiler_dir),
                    userviews=userviews.validate_compiler(args.user_views_compiler_dir),
                    anoncall=anoncall.validate_compiler(args.anoncall_compiler_dir),
                    bootcall=bootcall.validate_compiler(args.bootcall_compiler_dir))
    try:
        upstream = disjoint.validate_upstream(args.root)
        qualifications = producer_qualifications()
        assert sha(args.core_compiler.read_bytes()) == json.loads(CORE_LOCK.read_bytes())['compiler_sha256']
        paths = dict(kernel=args.kernel_compiler_dir/'compiler-rebuilt-2',
                     views=args.views_compiler_dir/'compiler-rebuilt-2',
                     subviews=args.subviews_compiler_dir/'compiler-rebuilt-2',
                     disjoint=args.disjoint_compiler_dir/'compiler-rebuilt-2',
                     disjoint_source=args.disjoint_compiler_dir/'candidate/candidate-self.hepta', core=args.core_compiler,
                     vmviews=args.vm_views_compiler_dir/'compiler-rebuilt-2',
                     userviews=args.user_views_compiler_dir/'compiler-rebuilt-2',
                     anoncall=args.anoncall_compiler_dir/'compiler-rebuilt-2',
                     bootcall=args.bootcall_compiler_dir/'compiler-rebuilt-2')
        tools = {name: tool_identity(path) for name, path in paths.items()}
        tools.update(python=tool_identity(sys.executable))
        for name in ('ld', 'nm', 'objcopy', 'objdump'):
            tools[name] = tool_identity(shutil.which(name))
        frozen = identities()
        report.update(upstream=upstream, producer_qualifications=qualifications, tools=tools,
                      source_inputs=frozen, source_inputs_sha256=identity_digest(frozen))
        for name, expected in frozen.items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            assert sha(target.read_bytes()) == expected
        save()
        for bridge, directory in ((True, output/'bridge/candidate'), (False, output/'candidate')):
            command = [sys.executable, '-I', '-S', '-B', str(ROOT/'tools/hia_timercall_overlay.py'),
                       '--root', str(args.root), '--output', str(directory)]
            if bridge:
                command.append('--bridge')
            authored = subprocess.run(command, capture_output=True, timeout=120)
            prefix = output / ('bridge-authoring' if bridge else 'authoring')
            prefix.with_suffix('.stdout').write_bytes(authored.stdout)
            prefix.with_suffix('.stderr').write_bytes(authored.stderr)
            assert authored.returncode == 0, authored.stderr.decode(errors='replace')
            shape = json.loads((directory/'authoring-report.json').read_bytes())
            assert not shape['measurement_only'] and shape['compiler_only_bridge'] == bridge
            assert shape['functions'] <= 192 and shape['blocks'] <= 2048
            assert shape['instructions'] <= (10000 if bridge else overlay.COMPILER_INSTRUCTIONS)
            report['bridge_authoring_shape' if bridge else 'authoring_shape'] = {
                k: shape[k] for k in ('functions', 'blocks', 'instructions', 'source_bytes')}
        bridge_text = (output/'bridge/candidate/authoring-source.txt').read_text()
        assert '@' + overlay.PROFILE + '@' not in bridge_text and '@privilege@' not in bridge_text
        original_shape = json.loads((args.disjoint_compiler_dir/'candidate/authoring-report.json').read_bytes())
        bridge_shape = json.loads((output/'bridge/candidate/authoring-report.json').read_bytes())
        full_shape = json.loads((output/'candidate/authoring-report.json').read_bytes())
        assert original_shape['private_layout'] == bridge_shape['private_layout'] == full_shape['private_layout']
        report.update(private_layout=full_shape['private_layout'], private_layout_unchanged=True,
                      old_authoring_shape={k: original_shape[k] for k in ('functions', 'blocks', 'instructions', 'source_bytes')})
        bridge_seed = (output/'bridge/candidate/candidate-seed.hepta').read_bytes()
        bridge_self = (output/'bridge/candidate/candidate-self.hepta').read_bytes()
        successor = (output/'candidate/candidate-self.hepta').read_bytes()
        assert bridge_seed.split(b'\n', 1)[1] == bridge_self.split(b'\n', 1)[1]
        assert bridge_seed.split(b'\n', 1)[0] == b'hia-asm.v1 hepta.hia.program.v8 selfhost_exec'
        assert bridge_self.split(b'\n', 1)[0] == successor.split(b'\n', 1)[0] == (
            'hia-asm.v1 ' + overlay.COMPILER_PROFILE + ' selfhost_exec').encode()
        assert (output/'candidate/candidate-seed.hepta').read_bytes() == successor
        compiler = paths['kernel']
        for name, source in (('compiler-seed', bridge_seed), ('compiler-rebuilt', bridge_self)):
            target = output/'bridge'/name
            report['bridge_stages'].append(compile_stage(compiler, source, target)); save()
            compiler = target
        bridge_bytes = compiler.read_bytes()
        assert (output/'bridge/compiler-seed').read_bytes() == bridge_bytes
        report.update(bridge_successor_rebuilds=1, both_bridge_executables_byte_identical=True)
        paths['bridge'] = compiler
        for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
            target = output/name
            report['stages'].append(compile_stage(compiler, successor, target)); save()
            compiler = target
        compiler_bytes = compiler.read_bytes()
        for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1'):
            assert (output/name).read_bytes() == compiler_bytes
        report.update(native_successor_rebuilds=3, all_four_native_executables_byte_identical=True,
                      compiler_sha256=sha(compiler_bytes))
        paths['compiler'] = compiler
        save()
        qualified = qualifier.qualify(output/'qualification', paths)
        assert qualified['status'] == 'PASS'
        report['qualification'] = qualified
        stable = qualification_summary(qualified)
        candidate = dict(schema='heptakernel.hia-timercall-toolchain-lock.v1',
            profile=overlay.PROFILE, compiler_profile=overlay.COMPILER_PROFILE,
            compiler_sha256=sha(compiler_bytes), compiler_bytes=len(compiler_bytes),
            compiler_source_sha256=sha(successor),
            bridge_compiler_sha256=sha(bridge_bytes), bridge_compiler_bytes=len(bridge_bytes),
            bridge_seed_sha256=sha(bridge_seed), bridge_source_sha256=sha(bridge_self),
            native_producer_sha256=tools['kernel']['sha256'],
            core_authoring_commit=upstream['commit'],
            core_authoring_source_sha256=upstream['selfhost_source_sha256'],
            authoring_python_manifest_sha256=upstream['authoring_python_manifest_sha256'],
            authoring_shape=report['authoring_shape'], bridge_authoring_shape=report['bridge_authoring_shape'],
            old_authoring_shape=report['old_authoring_shape'], private_layout=report['private_layout'],
            source_inputs_sha256=identity_digest(frozen),
            preserved_inputs={name: frozen[name] for name in PRESERVED},
            qualification=stable, qualification_sha256=identity_digest(stable),
            privileged_imports={name: dict(parameters=list(types), result=overlay.PRIVILEGED_RESULTS[name], effects=overlay.PRIVILEGED_EFFECTS[name], scalar_words=len(types))
                                for name, types in overlay.PRIVILEGED_IMPORTS.items()},
            metadata=dict(section=contract.SECTION, magic=contract.MAGIC.decode(), contract=contract.CONTRACT),
            instruction_limits=dict(old_payload=8192, new_payload=8192, old_compiler=10000,
                                    released_anoncall_compiler=10240,
                                    new_compiler=overlay.COMPILER_INSTRUCTIONS),
            native_successor_rebuilds=3, bridge_successor_rebuilds=1,
            new_external_seed=False, python_machine_codegen=False,
            ordinary_native_gate_unchanged=True, unified_mixed_gate_qualified=False,
            actual_privileged_terminal_calls=0, guest_executions=0, full_linux_acceptance='HOLD')
        (output/'candidate-lock.json').write_text(json.dumps(candidate, indent=2, sort_keys=True) + '\n')
        if not args.candidate:
            assert json.loads(LOCK.read_bytes()) == candidate, 'new profile does not reproduce its exact release lock'
        for name in ('compiler-seed','compiler','compiler-rebuilt-1','compiler-rebuilt-2'):
            assert (output/name).read_bytes() == compiler_bytes
        for name in ('compiler-seed','compiler-rebuilt'):
            assert (output/'bridge'/name).read_bytes() == bridge_bytes
        assert contract.inspect_object((output/'qualification/probe.o').read_bytes(),
            imports=qualifier.IMPORTS,exports=qualifier.EXPORTS) == qualified['probe']
        assert identities() == frozen
        assert disjoint.validate_upstream(args.root) == upstream
        assert producer_qualifications() == qualifications
        assert {name: tool_identity(row['path']) for name, row in tools.items()} == tools
        report.update(status='PASS', source_and_producers_reread_unchanged=True,
                      old_profile_locks_unchanged=True, artifacts=artifacts(output),
                      qualification_sha256=identity_digest(stable))
        save()
        print(json.dumps(dict(status='PASS', released=report['released'],
                              compiler_sha256=report['compiler_sha256'],
                              source_inputs=len(frozen), qualification_sha256=identity_digest(stable)), sort_keys=True), flush=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    if not args.candidate:
        print(json.dumps(validate_compiler(output), sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
