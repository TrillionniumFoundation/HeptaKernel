#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Focused source/effect qualification for the separate kernel-view profile."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import kernel_views_contract as contract
from hia_link_scalar_support import gate_call
from hia_link_views_support import abi_records, bundle
from hia_view_prelink24 import load_gate

sha = contract.sha
OLD_SOURCES = (
    ('write-preflight', 'src/x86_vfs_write_preflight.hepta', 'views'),
    ('owner', 'src/x86_vfs_exec_io_syscalls.hepta', 'views'),
    ('write-commit', 'src/x86_vfs_write_commit.hepta', 'subviews'),
    ('read-preflight', 'src/x86_vfs_read_preflight.hepta', 'views'),
    ('read-stage', 'src/x86_vfs_read_stage.hepta', 'views'),
    ('read-commit', 'src/x86_vfs_read_commit.hepta', 'subviews'),
)


def refusals(source):
    text = source.decode()
    raw_import = 'import native_usercopy(u64,mutbuf,u64) -> (u64) effects(privilege,read,write,trap)'
    rows = {}
    for profile in ('hepta.hia.program.v8', 'hepta.hia.program.link-scalar.v1',
                    'hepta.hia.program.link-views.v1', 'hepta.hia.program.subviews.v1'):
        rows['ordinary-' + profile.split('.')[-2]] = text.replace(contract.PROFILE, profile, 1)
    for effect in ('privilege', 'read', 'write', 'trap'):
        effects = ','.join(value for value in ('privilege', 'read', 'write', 'trap') if value != effect)
        rows['raw-import-missing-' + effect] = text.replace(raw_import, raw_import.replace('privilege,read,write,trap', effects), 1)
        for name in contract.EXPORTS:
            declaration = 'fn ' + name + '(request:mutbuf,stage:mutbuf,state:mutbuf) -> (u64) effects(privilege,read,write,trap)'
            rows[name + '-missing-' + effect] = text.replace(declaration, declaration.replace('privilege,read,write,trap', effects), 1)
    for name, bad in (
        ('raw-readbuf', raw_import.replace('mutbuf', 'readbuf')),
        ('raw-result-width', raw_import.replace('-> (u64)', '-> (u32)')),
        ('raw-first-width', raw_import.replace('(u64,mutbuf,u64)', '(u32,mutbuf,u64)')),
        ('raw-last-width', raw_import.replace('(u64,mutbuf,u64)', '(u64,mutbuf,u32)')),
        ('raw-import-arity', raw_import.replace('(u64,mutbuf,u64)', '(u64,mutbuf)')),
        ('unknown-privileged-import', raw_import.replace('native_usercopy', 'unsupported_copy')),
        ('duplicate-privilege', raw_import.replace('privilege,read', 'privilege,privilege,read')),
        ('allocation', raw_import.replace('privilege,read', 'alloc,privilege,read')),
        ('atomic', raw_import.replace('privilege,read', 'atomic,privilege,read')),
    ):
        rows[name] = text.replace(raw_import, bad, 1)
    rows['transitive-privilege'] = text + '''fn ordinary_proxy(q:mutbuf,d:mutbuf,s:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(q:mutbuf,d:mutbuf,s:mutbuf)
  result:u64 = call(q,d,s) {"function":"native_vfs_read_usercopy"}
  ret(result)
end
'''
    assert len(rows) == 26 and all(value != text for value in rows.values())
    return {name: value.encode() for name, value in rows.items()}


def compile_one(directory, name, compiler, source, *, accepted):
    prefix = directory / name
    prefix.with_suffix('.hepta').write_bytes(source)
    process = subprocess.run([str(compiler)], input=source, env={'PATH': ''}, capture_output=True, timeout=90)
    prefix.with_suffix('.stdout').write_bytes(process.stdout)
    prefix.with_suffix('.stderr').write_bytes(process.stderr)
    receipt = dict(name=name, compiler_sha256=sha(compiler.read_bytes()), source_sha256=sha(source),
                   exit=process.returncode, output_bytes=len(process.stdout), output_sha256=sha(process.stdout),
                   empty_path=True)
    if accepted:
        assert process.returncode == 0 and process.stdout.startswith(b'\x7fELF'), receipt
        prefix.with_suffix('.o').write_bytes(process.stdout)
    else:
        assert process.returncode == 2 and not process.stdout, receipt
    return process.stdout, receipt


def qualify(directory, compiler, base_kernel, views, subviews, core):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    paths = {key: Path(value).resolve() for key, value in
             dict(compiler=compiler, base_kernel=base_kernel, views=views, subviews=subviews, core=core).items()}
    report = dict(schema='heptakernel.kernel-view-qualification.v1', status='FAIL',
                  guest_executions=0, compiler_refusals=[], old_profile_objects={},
                  no_subject_or_compiler_binary_mutations=True,
                  ordinary_gate_not_extended=True, general_privileged_linker_qualified=False)
    try:
        source = contract.SOURCE.read_bytes()
        report['source_binding'] = contract.source_binding()
        first, first_receipt = compile_one(directory, 'coordinator', paths['compiler'], source, accepted=True)
        second, second_receipt = compile_one(directory, 'coordinator-repeat', paths['compiler'], source, accepted=True)
        assert first == second
        report.update(coordinator=contract.inspect_object(first),
                      identical_empty_path_compiles=[first_receipt, second_receipt])
        for name, bad in refusals(source).items():
            _, receipt = compile_one(directory, name, paths['compiler'], bad, accepted=False)
            report['compiler_refusals'].append(receipt)
        for name in ('base_kernel', 'views', 'subviews'):
            _, receipt = compile_one(directory, 'old-compiler-' + name, paths[name], source, accepted=False)
            report['compiler_refusals'].append(receipt)
        objects = []
        for name, relative, profile in OLD_SOURCES:
            original = (ROOT / relative).read_bytes()
            if name == 'owner':
                old_header, body = original.split(b'\n', 1)
                assert old_header == b'hia-asm.v1 hepta.hia.program.v8 selfhost_elf'
                original = (b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n'
                            b'exports(vfs_exec_io_syscalls)\n' + body)
            baseline, base_receipt = compile_one(directory, name + '-old', paths[profile], original, accepted=True)
            observed, new_receipt = compile_one(directory, name + '-new', paths['compiler'], original, accepted=True)
            assert baseline == observed, ('published ordinary profile changed', name)
            assert '.hia.kabi' not in contract.elf(observed)['sections']
            report['old_profile_objects'][name] = dict(source=relative, source_sha256=sha(original),
                                                     object_sha256=sha(observed), old=base_receipt, new=new_receipt)
            objects.append(directory / (name + '-new.o'))
        gate_dir = directory / 'ordinary-gate'
        gate_dir.mkdir()
        library, gate, gate_receipt = load_gate(gate_dir, paths['core'])
        observations = []
        for name, raws, accepted in (
            ('ordinary-six', [path.read_bytes() for path in objects], True),
            ('privileged-object-refused', [first], False),
        ):
            payload = bundle(raws)
            code, answer, workspace = gate_call(gate, payload)
            (gate_dir / (name + '.input')).write_bytes(payload)
            (gate_dir / (name + '.output')).write_bytes(answer)
            (gate_dir / (name + '.workspace')).write_bytes(workspace)
            assert (code == 0) == accepted
            if not accepted:
                assert answer == b'\xa5' * 256
            observations.append(dict(name=name, code=code, input_sha256=sha(payload),
                                     output_sha256=sha(answer), workspace_sha256=sha(workspace)))
        ordinary_records = [row for path in objects for row in abi_records(path)]
        assert len(ordinary_records) == 11
        report.update(status='PASS', ordinary_gate=gate_receipt, gate_observations=observations,
                      ordinary_provider_bindings=contract.bind_provider_signatures(report['coordinator'], ordinary_records),
                      all_six_ordinary_objects_byte_identical=True,
                      compiler_source_refusals=len(report['compiler_refusals']))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        (directory / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report
