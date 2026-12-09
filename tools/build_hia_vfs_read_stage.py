#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and seal native read stage/commit with unchanged admission and owner."""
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
import vfs_read_stage_support as source

STAGE = source.STAGE
COMMIT = source.COMMIT
STAGE_ENTRY = source.STAGE_ENTRY
COMMIT_ENTRY = source.COMMIT_ENTRY
sha = strict.sha


def build_bundle(compiler, views_compiler, core_compiler, output, *,
                 stage_source=None, commit_source=None, preflight_source=None,
                 owner_source=None, symbol_suffix=''):
    compiler, views_compiler, core_compiler = (
        Path(p).resolve() for p in (compiler, views_compiler, core_compiler))
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    assert not symbol_suffix or re.fullmatch(r'_[A-Za-z0-9_]+', symbol_suffix)
    controls = dict(stage=stage_source is not None, commit=commit_source is not None,
                    preflight=preflight_source is not None, owner=owner_source is not None,
                    symbol_suffix=symbol_suffix)
    report = dict(schema='heptakernel.native-vfs-read-stage-build.v1', status='FAIL',
                  production=not any(controls.values()), controls=controls,
                  exports=[STAGE_ENTRY + symbol_suffix, COMMIT_ENTRY + symbol_suffix],
                  root_sizes=[136, 4096, 9024], result_bits=64,
                  stage_prefix_offset=0, copied_count_offset=128,
                  numeric_address_contract=True, resident_disjoint_roots_required=True,
                  exclusive_stable_state_required=True, native_user_fault_recovery=False,
                  full_linux_acceptance='HOLD', native_guest_executions=0,
                  objects={}, object_paths=[])

    def save():
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')

    try:
        qualifications = dict(subviews=subviews.validate_compiler(compiler.parent),
                              views=views.validate_compiler(views_compiler.parent))
        assert sha(compiler.read_bytes()) == subviews.load_lock()['compiler_sha256']
        assert sha(views_compiler.read_bytes()) == views.load_lock()['compiler_sha256']
        core_lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core_compiler.read_bytes()) == core_lock['compiler_sha256']
        binding = source.binding()
        paths = {STAGE, COMMIT, source.preflight.SOURCE, source.retained.SOURCE,
                 Path(__file__).resolve(), ROOT / 'src/hia_view_prelink.hepta',
                 ROOT / 'tools/vfs_read_stage.mk',
                 *ROOT.glob('compatibility/*toolchain-lock.json')}
        for module in tuple(sys.modules.values()):
            filename = getattr(module, '__file__', None)
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(ROOT) and path.is_file():
                    paths.add(path)
                    paths.update(v.resolve() for v in vars(module).values()
                                 if isinstance(v, Path) and v.is_file()
                                 and v.resolve().is_relative_to(ROOT))
        frozen = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}
        tool_paths = dict(core=core_compiler, views=views_compiler, subviews=compiler,
                          python=Path(sys.executable).resolve())
        for name in ('ld', 'nm'):
            tool_paths[name] = Path(shutil.which(name)).resolve()
        tool_ids = {name: dict(path=str(p), sha256=sha(p.read_bytes()))
                    for name, p in tool_paths.items()}
        report.update(source_inputs=frozen, tools=tool_ids,
                      compiler_qualifications=qualifications, source_binding=binding)
        for p in paths:
            target = output / 'inputs' / p.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(p.read_bytes())
        save()
        original = source.retained.SOURCE.read_bytes() if owner_source is None else bytes(owner_source)
        provider = strict.provider_source(original, 'vfs_exec_io_syscalls', symbol_suffix)
        codes = {
            'preflight': source.preflight.SOURCE.read_bytes() if preflight_source is None else bytes(preflight_source),
            'stage': STAGE.read_bytes() if stage_source is None else bytes(stage_source),
            'commit': COMMIT.read_bytes() if commit_source is None else bytes(commit_source),
        }
        if symbol_suffix:
            for name in codes:
                for symbol in (STAGE_ENTRY, COMMIT_ENTRY, 'vfs_read_preflight', 'vfs_exec_io_syscalls'):
                    codes[name] = re.sub(rb'\b' + symbol.encode() + rb'\b',
                                         (symbol + symbol_suffix).encode(), codes[name])
        entries = [('preflight', views_compiler, codes['preflight']),
                   ('owner', views_compiler, provider),
                   ('stage', views_compiler, codes['stage']),
                   ('commit', compiler, codes['commit'])]
        for name, producer, code in entries:
            row = strict.compile_twice(producer, output, name, code)
            report['objects'][name] = row
            report['object_paths'].append(row['path'])
            save()
        expected = [report['objects'][name]['object_sha256'] for name, _, _ in entries]
        report.update(admit_and_link(core_compiler, output,
                                    [Path(p) for p in report['object_paths']],
                                    COMMIT_ENTRY + symbol_suffix,
                                    expected_object_sha256=expected))
        assert tuple(report['prelink'][name] for name in ('objects', 'records', 'relocations')) == (4, 7, 3)
        assert frozen == {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}
        assert tool_ids == {name: dict(path=str(p), sha256=sha(p.read_bytes()))
                            for name, p in tool_paths.items()}
        assert qualifications == dict(subviews=subviews.validate_compiler(compiler.parent),
                                      views=views.validate_compiler(views_compiler.parent))
        report.update(status='PASS', all_source_and_tool_inputs_reread=True,
                      original_preflight_unchanged=preflight_source is None,
                      original_owner_body_unchanged=owner_source is None,
                      compiler_outputs_bound_to_sealed_link_inputs=True)
    except BaseException as exc:
        report['exception'] = repr(exc)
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
                          args.views_compiler_dir / 'compiler-rebuilt-2', args.core_compiler,
                          args.output)
    print(json.dumps({name: report[name] for name in ('status', 'exports', 'object_paths')}))


if __name__ == '__main__':
    main()
