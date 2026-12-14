#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce and qualify the isolated exact-terminal TLS-call compiler."""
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
    raise SystemExit('TLS-call bootstrap requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootstrap_hia_kernel as kernel
import bootstrap_hia_link_disjoint as disjoint
import hia_tlscall_overlay as overlay
import tlscall_contract as contract
import test_hia_tlscall_transport as qualifier

LOCK = ROOT / 'compatibility/hia-tlscall/toolchain-lock.json'
CORE_LOCK = ROOT / 'compatibility/hia-toolchain-lock.json'
PRESERVED = (
    'compatibility/hia-anoncall/toolchain-lock.json',
    'compatibility/hia-bootcall/toolchain-lock.json',
    'compatibility/hia-compact/toolchain-lock.json',
    'compatibility/hia-irq-user-toolchain-lock.json',
    'compatibility/hia-kernel-rf-toolchain-lock.json',
    'compatibility/hia-kernel-toolchain-lock.json',
    'compatibility/hia-kernel-views-toolchain-lock.json',
    'compatibility/hia-link-disjoint-toolchain-lock.json',
    'compatibility/hia-link-scalar-toolchain-lock.json',
    'compatibility/hia-link-subviews-toolchain-lock.json',
    'compatibility/hia-link-views-toolchain-lock.json',
    'compatibility/hia-pf-user-toolchain-lock.json',
    'compatibility/hia-syscall-capture-toolchain-lock.json',
    'compatibility/hia-toolchain-lock.json',
    'compatibility/hia-user-frame-toolchain-lock.json',
    'compatibility/hia-user-views-toolchain-lock.json',
    'compatibility/hia-usercopy-toolchain-lock.json',
    'compatibility/hia-vfs-usercopy-dispatch-lock.json',
    'compatibility/hia-view-prelink24-lock.json',
    'compatibility/hia-view-prelink32-lock.json',
    'compatibility/hia-vm-views-toolchain-lock.json',
    'compatibility/linux-shmem-reference-lock.json',
    'compatibility/linux-source-lock.json',
    'compatibility/qemu-pf-rsvd-toolchain-lock.json',
)
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def input_paths():
    """Static local import closure and explicitly preserved release dependencies."""
    seeds = [Path(__file__).resolve(), Path(overlay.__file__).resolve(),
             Path(contract.__file__).resolve(), Path(qualifier.__file__).resolve(),
             ROOT / 'tools/record_hia_tlscall_ci.py']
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
    seen.update(disjoint.input_paths())
    seen.update(ROOT / name for name in PRESERVED)
    seen.update(ROOT / path for _, path, _ in qualifier.OLD_SOURCES)
    seen.update(ROOT / path for path in ('compatibility/hia-tlscall-profile.json',
        'compatibility/disk-init-boot-stack-abi.json',
        '.github/workflows/native-hia-tlscall.yml',
        'docs/native-hia-tlscall-qualification.md'))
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
    """Exclude actual host addresses and path-dependent compiler receipts."""
    return qualifier.stable_summary(q)

def validate_compiler(directory):
    """Released-only API; proposed candidates cannot supply runtime producers."""
    directory = Path(directory).resolve()
    lock = json.loads(LOCK.read_bytes())
    report = json.loads((directory / 'report.json').read_bytes())
    assert lock['schema'] == 'heptakernel.hia-tlscall-toolchain-lock.v1'
    assert report['schema'] == 'heptakernel.hia-tlscall-bootstrap.v1'
    assert report['status'] == 'PASS' and report['released'] is True
    assert json.loads((directory / 'candidate-lock.json').read_bytes()) == lock
    frozen = identities()
    assert frozen == report['source_inputs']
    assert identity_digest(frozen) == lock['source_inputs_sha256'] == report['source_inputs_sha256']
    assert lock['preserved_inputs'] == {name: frozen[name] for name in PRESERVED}
    assert report['source_and_producers_reread_unchanged'] and report['private_layout_unchanged']
    assert report['native_successor_rebuilds'] == 3 and report['all_four_native_executables_byte_identical']
    assert report['bridge_successor_rebuilds'] == 1 and report['both_bridge_executables_byte_identical']
    for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
        raw = (directory / name).read_bytes()
        assert (len(raw), sha(raw)) == (lock['compiler_bytes'], lock['compiler_sha256'])
    for name in ('compiler-seed', 'compiler-rebuilt'):
        raw = (directory / 'bridge' / name).read_bytes()
        assert (len(raw), sha(raw)) == (lock['bridge_compiler_bytes'], lock['bridge_compiler_sha256'])
    for path, key in (('bridge/candidate/candidate-seed.hepta', 'bridge_seed_sha256'),
                      ('bridge/candidate/candidate-self.hepta', 'bridge_source_sha256'),
                      ('candidate/candidate-self.hepta', 'compiler_source_sha256')):
        assert sha((directory / path).read_bytes()) == lock[key]
    assert report['authoring_shape'] == lock['authoring_shape']
    assert report['bridge_authoring_shape'] == lock['bridge_authoring_shape']
    assert report['private_layout'] == lock['private_layout']
    assert artifacts(directory) == report['artifacts']
    qualified = json.loads((directory / 'qualification/report.json').read_bytes())
    assert qualified == report['qualification']
    assert qualifier.inventory(directory / 'qualification') == qualified['artifact_files']
    stable = qualification_summary(qualified)
    assert stable == lock['qualification']
    assert identity_digest(stable) == lock['qualification_sha256'] == report['qualification_sha256']
    assert disjoint.validate_upstream(Path(report['upstream']['path'])) == report['upstream']
    original = report['producer_directories']
    assert kernel.validate_compiler(Path(original['kernel'])) == report['producer_qualifications']['kernel']
    assert disjoint.validate_compiler(Path(original['disjoint'])) == report['producer_qualifications']['disjoint']
    assert {name: tool_identity(row['path']) for name, row in report['tools'].items()} == report['tools']
    return dict(directory=str(directory), compiler_sha256=lock['compiler_sha256'],
        compiler_source_sha256=lock['compiler_source_sha256'], producer_sha256=lock['native_producer_sha256'],
        bridge_successor_rebuilds=1, native_successor_rebuilds=3, lock_sha256=sha(LOCK.read_bytes()),
        report_sha256=sha((directory / 'report.json').read_bytes()),
        source_inputs_sha256=identity_digest(frozen), qualification_sha256=identity_digest(stable),
        released=True, normal_host_transport_qualified=True,
        actual_privileged_terminal_calls=0, guest_executions=0, runtime_qualified=False)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    names = ('root', 'kernel-compiler-dir', 'disjoint-compiler-dir', 'output')
    for name in names:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--candidate', action='store_true',
                        help='write a proposed lock into the new output only')
    args = parser.parse_args()
    for name in names:
        key = name.replace('-', '_'); setattr(args, key, getattr(args, key).resolve())
    output = args.output; output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.hia-tlscall-bootstrap.v1', status='FAIL',
                  released=not args.candidate, new_external_seed=False,
                  python_machine_codegen=False, ordinary_native_gate_unchanged=True,
                  unified_mixed_gate_qualified=False, guest_executions=0,
                  full_linux_acceptance='HOLD', bridge_stages=[], stages=[])
    def save():
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    def producer_qualifications():
        return dict(kernel=kernel.validate_compiler(args.kernel_compiler_dir),
                    disjoint=disjoint.validate_compiler(args.disjoint_compiler_dir))
    try:
        upstream = disjoint.validate_upstream(args.root)
        qualifications = producer_qualifications()
        paths = dict(kernel=args.kernel_compiler_dir/'compiler-rebuilt-2',
                     disjoint=args.disjoint_compiler_dir/'compiler-rebuilt-2',
                     disjoint_source=args.disjoint_compiler_dir/'candidate/candidate-self.hepta')
        tools = {name: tool_identity(path) for name, path in paths.items()}
        tools.update(python=tool_identity(sys.executable))
        for name in ('ld', 'nm', 'objcopy', 'objdump'):
            tools[name] = tool_identity(shutil.which(name))
        frozen = identities()
        report.update(upstream=upstream, producer_qualifications=qualifications,
                      producer_directories=dict(kernel=str(args.kernel_compiler_dir),disjoint=str(args.disjoint_compiler_dir)), tools=tools,
                      source_inputs=frozen, source_inputs_sha256=identity_digest(frozen))
        for name, expected in frozen.items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            assert sha(target.read_bytes()) == expected
        save()
        for bridge, directory in ((True, output/'bridge/candidate'), (False, output/'candidate')):
            command = [sys.executable, '-I', '-S', '-B', str(ROOT/'tools/hia_tlscall_overlay.py'),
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
        assert '@' + overlay.PROFILE + '@' not in bridge_text and '@privilege@' not in bridge_text and '@atomic@' not in bridge_text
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
        candidate = dict(schema='heptakernel.hia-tlscall-toolchain-lock.v1',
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
            privileged_imports={name: dict(parameters=params, result=result, effects=effects,
                register_words=sum(2 if typ in (6,7) else 1 for typ in params))
                for name,(params,result,effects) in contract.TERMINALS.items()},
            metadata=dict(section=contract.SECTION, magic=contract.MAGIC.decode(), contract=contract.CONTRACT),
            instruction_limits=dict(old_payload=8192, new_payload=8192, old_compiler=10000,
                                    new_compiler=overlay.COMPILER_INSTRUCTIONS),
            native_successor_rebuilds=3, bridge_successor_rebuilds=1,
            new_external_seed=False, python_machine_codegen=False,
            ordinary_native_gate_unchanged=True, unified_mixed_gate_qualified=False,
            normal_host_transport_qualified=True, actual_privileged_terminal_calls=0, guest_executions=0,
            runtime_qualified=False, default_syscall_158_integrated=False,
            full_hia_rewrite_complete=False, full_linux_acceptance='HOLD')
        (output/'candidate-lock.json').write_text(json.dumps(candidate, indent=2, sort_keys=True) + '\n')
        if not args.candidate:
            assert json.loads(LOCK.read_bytes()) == candidate, 'new profile does not reproduce its exact release lock'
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
