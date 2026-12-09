#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the unchanged sequential owner to a native direct user-write entry."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootstrap_hia_link_subviews as subviews
import bootstrap_hia_link_views as views
import build_hia_vfs_linked_io as strict
from build_hia_linux_vfs_dispatch import admit_and_link
import vfs_exec_io_syscall_support as owner

SOURCE = ROOT / 'src/x86_vfs_write_user.hepta'
EXPORT = 'native_vfs_write_user'
sha = strict.sha


def build_bundle(compiler, views_compiler, core_compiler, output, *,
                 router_source=None, owner_source=None, symbol_suffix=''):
    compiler, views_compiler, core_compiler = (
        Path(p).resolve() for p in (compiler, views_compiler, core_compiler))
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    assert not symbol_suffix or re.fullmatch(r'_[A-Za-z0-9_]+', symbol_suffix)
    exported = EXPORT + symbol_suffix
    report = dict(schema='heptakernel.native-vfs-write-user-build.v1', status='FAIL',
                  exported=exported, production=router_source is None and owner_source is None and not symbol_suffix,
                  router_control=router_source is not None, owner_control=owner_source is not None,
                  symbol_suffix=symbol_suffix, external_buffers_must_be_disjoint=True,
                  root_sizes=[224, 4096, 9024], supported_syscalls=[1], result_bits=64,
                  direct_user_window_base=0x600000, whole_page_staging=False,
                  fault_recovery=False, full_linux_acceptance='HOLD',
                  native_guest_executions=0, objects={}, object_paths=[])

    def save():
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')

    try:
        qualifications = dict(subviews=subviews.validate_compiler(compiler.parent),
                              views=views.validate_compiler(views_compiler.parent))
        assert sha(compiler.read_bytes()) == subviews.load_lock()['compiler_sha256']
        assert sha(views_compiler.read_bytes()) == views.load_lock()['compiler_sha256']
        core_lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core_compiler.read_bytes()) == core_lock['compiler_sha256']
        binding = owner.binding()
        paths = {SOURCE, owner.SOURCE, Path(__file__).resolve(), ROOT / 'src/hia_view_prelink.hepta',
                 *ROOT.glob('compatibility/*toolchain-lock.json')}
        for module in tuple(sys.modules.values()):
            filename = getattr(module, '__file__', None)
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(ROOT) and path.is_file():
                    paths.add(path)
        frozen = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}
        tool_paths = dict(core=core_compiler, views=views_compiler, subviews=compiler,
                          python=Path(sys.executable).resolve())
        for name in ('ld', 'nm'):
            tool_paths[name] = Path(shutil.which(name)).resolve()
        tool_ids = {name: dict(path=str(p), sha256=sha(p.read_bytes())) for name, p in tool_paths.items()}
        report.update(source_inputs=frozen, tools=tool_ids, compiler_qualifications=qualifications,
                      owner_binding=binding)
        for p in paths:
            target = output / 'inputs' / p.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(p.read_bytes())
        save()
        original = owner.SOURCE.read_bytes() if owner_source is None else bytes(owner_source)
        provider = strict.provider_source(original, 'vfs_exec_io_syscalls', symbol_suffix)
        source = SOURCE.read_bytes() if router_source is None else bytes(router_source)
        if symbol_suffix:
            for symbol in (EXPORT, 'vfs_exec_io_syscalls'):
                source = re.sub(rb'\b' + symbol.encode() + rb'\b', (symbol + symbol_suffix).encode(), source)
        for name, producer, code in (('owner', views_compiler, provider), ('router', compiler, source)):
            row = strict.compile_twice(producer, output, name, code)
            report['objects'][name] = row
            report['object_paths'].append(row['path'])
            save()
        expected = [report['objects'][name]['object_sha256'] for name in ('owner', 'router')]
        report.update(admit_and_link(core_compiler, output, [Path(p) for p in report['object_paths']],
                                    exported, expected_object_sha256=expected))
        assert tuple(report['prelink'][name] for name in ('objects', 'records', 'relocations')) == (2, 3, 1)
        assert frozen == {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}
        assert tool_ids == {name: dict(path=str(p), sha256=sha(p.read_bytes())) for name, p in tool_paths.items()}
        assert qualifications == dict(subviews=subviews.validate_compiler(compiler.parent),
                                      views=views.validate_compiler(views_compiler.parent))
        report.update(status='PASS', all_source_and_tool_inputs_reread=True,
                      owner_body_unchanged=owner_source is None,
                      compiler_outputs_bound_to_sealed_link_inputs=True)
    except BaseException as exc:
        report['error'] = repr(exc)
        raise
    finally:
        save()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir', 'views-compiler-dir', 'core-compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    report = build_bundle(args.compiler_dir / 'compiler-rebuilt-2',
                          args.views_compiler_dir / 'compiler-rebuilt-2', args.core_compiler, args.output)
    print(json.dumps({name: report[name] for name in ('status', 'exported', 'object_paths')}))


if __name__ == '__main__':
    main()
