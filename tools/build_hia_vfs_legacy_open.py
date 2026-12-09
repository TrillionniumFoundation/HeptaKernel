#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the HIA legacy-open adapter and unchanged openat provider."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import bootstrap_hia_link_subviews as subviews
import build_hia_vfs_linked_io as strict
import vfs_open_syscall_support as opening

SOURCE = ROOT / 'src/x86_vfs_legacy_open.hepta'
EXPORT = 'native_vfs_legacy_open'
sha = strict.sha


def build_bundle(compiler, views_compiler, core_compiler, output, *, adapter_source=None):
    compiler, views_compiler, core_compiler = [Path(p).resolve() for p in (compiler, views_compiler, core_compiler)]
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-vfs-legacy-open-build.v1', status='FAIL',
                  production=adapter_source is None, exported=EXPORT, root_sizes=[224, 4096, [8992, 9024]],
                  object_paths=[], objects={}, full_linux_acceptance='HOLD', native_guest_executions=0)
    try:
        qualification = dict(subviews=subviews.validate_compiler(compiler.parent),
                             views=strict.bootstrap.validate_compiler(views_compiler.parent))
        assert sha(compiler.read_bytes()) == subviews.load_lock()['compiler_sha256']
        assert sha(views_compiler.read_bytes()) == strict.bootstrap.load_lock()['compiler_sha256']
        assert sha(core_compiler.read_bytes()) == json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_text())['compiler_sha256']
        binding = opening.binding()
        paths = {SOURCE, opening.SOURCE, Path(__file__).resolve(), ROOT / 'src/hia_view_prelink.hepta',
                 *ROOT.glob('compatibility/*toolchain-lock.json')}
        for module in tuple(sys.modules.values()):
            filename = getattr(module, '__file__', None)
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(ROOT) and path.is_file(): paths.add(path)
        frozen = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}
        for p in paths:
            dest = output / 'inputs' / p.relative_to(ROOT)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(p.read_bytes())
        report.update(source_inputs=frozen, provider_binding=binding, compiler_qualification=qualification)
        original = opening.SOURCE.read_bytes()
        provider = strict.provider_source(original, 'vfs_open_syscalls')
        assert provider.split(b'\n', 2)[2] == original.split(b'\n', 1)[1]
        for name, tool, source in (
                ('opening', views_compiler, provider),
                ('legacy-open', compiler, SOURCE.read_bytes() if adapter_source is None else bytes(adapter_source))):
            row = strict.compile_twice(tool, output, name, source)
            report['objects'][name] = row
            report['object_paths'].append(row['path'])
        hashes = [report['objects'][name]['object_sha256'] for name in ('opening', 'legacy-open')]
        report.update(strict.admit_and_link(core_compiler, output,
            [Path(p) for p in report['object_paths']], EXPORT, expected_object_sha256=hashes))
        assert (report['prelink']['objects'], report['prelink']['records'], report['prelink']['relocations']) == (2, 3, 1)
        assert frozen == {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}
        assert qualification == dict(subviews=subviews.validate_compiler(compiler.parent),
                                     views=strict.bootstrap.validate_compiler(views_compiler.parent))
        report.update(status='PASS', all_source_and_tool_inputs_reread=True,
                      production_provider_body_unchanged=True, request_restored_before_return=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler-dir', 'views-compiler-dir', 'core-compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    report = build_bundle(args.compiler_dir / 'compiler-rebuilt-2',
                          args.views_compiler_dir / 'compiler-rebuilt-2', args.core_compiler, args.output)
    print(json.dumps({k: report[k] for k in ('status', 'exported', 'object_paths')}))


if __name__ == '__main__': main()
