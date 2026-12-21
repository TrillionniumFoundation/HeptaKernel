#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replace only the open owner in a verified existing ordinary VFS graph."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Normalized open qualification requires assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_x86_vfs_open_normalized as author
import bootstrap_hia_link_views as views
import build_hia_linux_vfs_dispatch as unified
from hia_link_views_support import abi_records


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=author.sha(raw))


def linked_source():
    contract = author.check()
    raw = author.SOURCE.read_bytes()
    assert raw.startswith(author.CORE_HEADER)
    result = author.LINK_HEADER + raw[len(author.CORE_HEADER):]
    assert author.sha(result) == contract['linked_source_sha256']
    return result


def donor_objects(report):
    """Accept existing graph report layouts, then rehash every actual object."""
    if 'object_inputs' in report:
        rows = report['object_inputs']
        graph = report['graph']
    elif 'ordinary_graph' in report:
        graph = report['ordinary_graph']
        assert len(graph['object_paths']) == len(graph['object_sha256'])
        rows = [dict(path=p, sha256=h) for p, h in
                zip(graph['object_paths'], graph['object_sha256'])]
    else:
        graph = report
        hashes = graph['prelink']['admitted_object_sha256']
        assert len(graph['object_paths']) == len(hashes)
        rows = [dict(path=p, sha256=h) for p, h in zip(graph['object_paths'], hashes)]
    assert report['status'] in ('PASS', 'COMPILED', 'BUILT')
    assert graph['prelink']['code'] == 0
    assert graph['prelink']['objects'] == len(rows)
    assert 1 <= len(rows) <= 32
    expected = graph['prelink']['admitted_object_sha256']
    assert expected == [row['sha256'] for row in rows]
    observed = [identity(row['path']) for row in rows]
    for before, after in zip(rows, observed):
        assert before['sha256'] == after['sha256']
        assert 'bytes' not in before or before['bytes'] == after['bytes']
    assert len({row['path'] for row in observed}) == len(observed)
    return observed, graph


def build(output, *, core_compiler, views_compiler_dir, donor_report):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema='heptakernel.native-vfs-open-normalized-build.v1',
                  status='FAIL', default_runtime_selected=False,
                  guest_executions=0, full_linux_acceptance='HOLD')
    try:
        contract = author.check()
        core = Path(core_compiler).resolve()
        core_lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
        assert identity(core)['sha256'] == core_lock['compiler_sha256']
        compiler_dir = Path(views_compiler_dir).resolve()
        qualification = views.validate_compiler(compiler_dir)
        compiler = compiler_dir / 'compiler-rebuilt-2'
        original = author.PREDECESSOR.read_bytes()
        original_linked = author.LINK_HEADER + original[len(author.CORE_HEADER):]
        inputs = output / 'inputs'; inputs.mkdir()
        for name, source in (('predecessor.hepta', original),
                             ('normalized.hepta', author.SOURCE.read_bytes()),
                             ('abi.json', author.ABI.read_bytes())):
            (inputs / name).write_bytes(source)
        objects = output / 'objects'; objects.mkdir()
        old = unified.strict.compile_twice(compiler, objects, 'predecessor', original_linked)
        new = unified.strict.compile_twice(compiler, objects, 'normalized', linked_source())
        old_abi, new_abi = abi_records(Path(old['path'])), abi_records(Path(new['path']))
        assert old_abi == new_abi, 'normalized provider changed its public native ABI'
        assert len(new_abi) == 1 and new_abi[0]['name'] == author.EXPORT
        assert new_abi[0]['kind'] == 2 and new_abi[0]['calls'] == 0
        donor_path = Path(donor_report).resolve(); donor_id = identity(donor_path)
        donor = json.loads(donor_path.read_bytes())
        rows, old_graph = donor_objects(donor)
        matches = [i for i, row in enumerate(rows) if row['sha256'] == old['object_sha256']]
        assert len(matches) == 1, 'donor does not contain exactly the freshly compiled frozen open owner'
        index = matches[0]
        paths = [Path(row['path']) for row in rows]
        hashes = [row['sha256'] for row in rows]
        paths[index], hashes[index] = Path(new['path']), new['object_sha256']
        admission_dir = output / 'admission'; admission_dir.mkdir()
        graph = unified.admit_and_link(core, admission_dir, paths,
            exported=unified.EXPORT, expected_object_sha256=hashes)
        for key in ('objects', 'records', 'relocations', 'object_capacity'):
            assert graph['prelink'][key] == old_graph['prelink'][key]
        assert graph['prelink']['admitted_object_sha256'] == hashes
        assert graph['linked']['admitted_objects_match_linked_objects']
        assert [row['object_sha256'] for row in graph['linked']['bindings']] == hashes
        assert identity(donor_path) == donor_id
        assert [identity(row['path']) for row in rows] == rows
        assert author.check() == contract
        result.update(status='COMPILED', source_binding=contract,
            source_inputs={str(p.relative_to(ROOT)): identity(p) for p in
                (author.PREDECESSOR, author.SOURCE, author.ABI, Path(author.__file__), Path(__file__))},
            core_compiler=identity(core), views_compiler=identity(compiler),
            views_qualification=qualification, original_compile=old, normalized_compile=new,
            native_abi=new_abi, exact_public_abi_preserved=True, donor_report=donor_id,
            donor_object_inputs=rows, replaced_index=index,
            unchanged_dependency_objects=len(rows)-1,
            graph=dict(object_paths=list(map(str,paths)), object_sha256=hashes, **graph),
            linked_library=identity(graph['linked']['path']),
            compilation_scope='old and new open owners freshly compiled twice; other graph objects retained',
            graph_requalified_with_original_native_gate=True,
            execution_credit_transferred_from_donor=False)
    except BaseException as error:
        result['error'] = repr(error)
        raise
    finally:
        (output / 'report.json').write_bytes(author.encoded(result))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-compiler', required=True, type=Path)
    parser.add_argument('--views-compiler-dir', required=True, type=Path)
    parser.add_argument('--donor-report', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    result = build(args.output, core_compiler=args.core_compiler,
                   views_compiler_dir=args.views_compiler_dir, donor_report=args.donor_report)
    print(json.dumps(dict(status=result['status'], replaced_index=result['replaced_index'],
        native_objects=result['graph']['prelink']['objects'],
        unchanged_dependency_objects=result['unchanged_dependency_objects'],
        native_calls=0, guest_executions=0)))


if __name__ == '__main__':
    main()
