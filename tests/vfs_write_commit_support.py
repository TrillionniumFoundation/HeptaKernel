#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind numeric write admission and staged-prefix publication to retained owners."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import bootstrap_hia_link_subviews as subviews
import bootstrap_hia_link_views as views
import build_hia_vfs_linked_io as strict
from build_hia_linux_vfs_dispatch import admit_and_link
import vfs_exec_io_syscall_support as owner
import vfs_write_preflight_support as preflight
from vfs_scalar_syscall_support import bodies

SOURCE = ROOT / 'src/x86_vfs_write_commit.hepta'
EXPORT = 'native_vfs_write_commit'
REFERENCE = ROOT / 'validation/native-vfs-write-commit-20261208/linux-reference'
sha = strict.sha


def shmem_binding():
    lock = json.loads((ROOT / 'compatibility/linux-source-lock.json').read_bytes())
    receipt = json.loads((REFERENCE / 'upstream.json').read_bytes())
    assert receipt['commit'] == lock['linux']['commit']
    assert receipt['mm_tree'] == next(row['tree'] for row in lock['inventories']['directory_counts']
                                    if row['path'] == 'mm')
    commit = json.loads((REFERENCE / 'commit.json').read_bytes())
    assert commit['sha'] == receipt['commit']
    trees = {}
    for filename, expected in (('root-tree-explicit.json', commit['tree']['sha']),
                               ('mm-tree.json', receipt['mm_tree'])):
        tree = json.loads((REFERENCE / filename).read_bytes())
        assert tree['sha'] == expected and tree['truncated'] is False
        entries = sorted(tree['tree'], key=lambda entry:
                         (entry['path'] + ('/' if entry['type'] == 'tree' else '')).encode())
        assert len({entry['path'] for entry in entries}) == len(entries)
        content = b''.join(format(int(entry['mode'], 8), 'o').encode() + b' ' +
                           entry['path'].encode() + b'\0' + bytes.fromhex(entry['sha'])
                           for entry in entries)
        assert hashlib.sha1(b'tree ' + str(len(content)).encode() + b'\0' + content).hexdigest() == expected
        trees[filename] = {entry['path']: entry for entry in entries}
    assert trees['root-tree-explicit.json']['mm']['sha'] == receipt['mm_tree']
    assert {row['path'] for row in receipt['files']} == {'mm/shmem.c', 'mm/filemap.c'}
    for row in receipt['files']:
        assert trees['mm-tree.json'][Path(row['path']).name]['sha'] == row['blob_sha']
        source = (REFERENCE / Path(row['path']).name).read_bytes()
        assert len(source) == row['bytes'] and sha(source) == row['sha256']
        assert hashlib.sha1(b'blob ' + str(len(source)).encode() + b'\0' + source).hexdigest() == row['blob_sha']
    shmem = (REFERENCE / 'shmem.c').read_text()
    filemap = (REFERENCE / 'filemap.c').read_text()
    assert 'if (pos + copied > inode->i_size)\n\t\ti_size_write(inode, pos + copied);' in shmem
    function = filemap[filemap.index('ssize_t generic_perform_write('):filemap.index('EXPORT_SYMBOL(generic_perform_write);')]
    assert function.index('status = a_ops->write_end(') < function.index('status = -EFAULT;')
    assert 'if (!written)\n\t\treturn status;\n\tiocb->ki_pos += written;' in function
    return dict(linux_version=lock['linux']['version'], reference=receipt,
                semantic_scope='shmem RAM inode size/bytes and shared cursor only',
                zero_copied_write_end_can_extend_size=True,
                cursor_advances_only_after_positive_written_count=True,
                reconstructed_git_trees=2, git_tree_member_blobs_verified=2,
                inode_generation_is_the_local_profile_change_counter=True)


def binding():
    functions = bodies(SOURCE.read_text())
    original = bodies(owner.SOURCE.read_text())
    helpers = ('read_request_u64', 'lc_put', 'lc_write_u64', 'lc_ofd_base',
               'io_inode_base', 'lc_state_at', 'lc_field', 'lc_read_table_u64', 'io_zero_gap')
    assert set(functions) == {EXPORT, 'wc_fault_hole', *helpers}
    assert all(functions[name] == original[name] for name in helpers)
    return dict(source_sha256=sha(SOURCE.read_bytes()), helper_names=list(helpers),
                unchanged_bound_helpers=True, preflight=preflight.binding(),
                owner=owner.binding(), request_bytes=136, staged_bytes=4096, state_bytes=9024,
                copied_count_offset=128, staged_prefix_offset=0, result_bits=64,
                transport='numeric-address-and-trusted-staged-prefix',
                fixed_original_user_window_required=False, exclusive_stable_owner_required=True,
                staged_prefix_is_a_trusted_transport_assertion=True,
                zero_prefix_sparse_hole_semantics=shmem_binding(),
                copier_fault_recovery_implemented_here=False, full_linux_acceptance='HOLD')


def build_bundle(compiler, views_compiler, core_compiler, output, *, commit_source=None):
    compiler, views_compiler, core_compiler = (Path(p).resolve() for p in
                                             (compiler, views_compiler, core_compiler))
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.native-vfs-write-commit-build.v1', status='FAIL',
                  exported=EXPORT, production=commit_source is None, result_bits=64,
                  objects={}, object_paths=[], full_linux_acceptance='HOLD')
    def save():
        (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    try:
        qualification = dict(subviews=subviews.validate_compiler(compiler.parent),
                             views=views.validate_compiler(views_compiler.parent))
        assert sha(compiler.read_bytes()) == subviews.load_lock()['compiler_sha256']
        assert sha(views_compiler.read_bytes()) == views.load_lock()['compiler_sha256']
        lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
        assert sha(core_compiler.read_bytes()) == lock['compiler_sha256']
        paths = {SOURCE, owner.SOURCE, preflight.SOURCE, Path(__file__).resolve(),
                 ROOT / 'src/hia_view_prelink.hepta', ROOT / 'compatibility/linux-source-lock.json',
                 *REFERENCE.iterdir(), *ROOT.glob('compatibility/*toolchain-lock.json')}
        for module in tuple(sys.modules.values()):
            filename = getattr(module, '__file__', None)
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(ROOT) and path.is_file():
                    paths.add(path)
        inputs = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        tool_paths = dict(core=core_compiler, views=views_compiler, subviews=compiler,
                          python=Path(sys.executable).resolve())
        for name in ('ld', 'nm'):
            tool_paths[name] = Path(shutil.which(name)).resolve()
        tool_ids = {name: dict(path=str(path), sha256=sha(path.read_bytes()))
                    for name, path in tool_paths.items()}
        report.update(inputs=inputs, qualification=qualification, source_binding=binding(), tools=tool_ids)
        for path in paths:
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(path.read_bytes())
        save()
        original = owner.SOURCE.read_bytes()
        payloads = [('preflight', views_compiler, preflight.SOURCE.read_bytes()),
                    ('owner', views_compiler, strict.provider_source(original, 'vfs_exec_io_syscalls')),
                    ('commit', compiler, SOURCE.read_bytes() if commit_source is None else bytes(commit_source))]
        for name, producer, source in payloads:
            row = strict.compile_twice(producer, output, name, source)
            report['objects'][name] = row
            report['object_paths'].append(row['path']); save()
        expected = [report['objects'][name]['object_sha256'] for name in ('preflight', 'owner', 'commit')]
        report.update(admit_and_link(core_compiler, output, [Path(p) for p in report['object_paths']],
                                    EXPORT, expected_object_sha256=expected))
        assert tuple(report['prelink'][name] for name in ('objects', 'records', 'relocations')) == (3, 5, 2)
        assert inputs == {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(paths)}
        assert tool_ids == {name: dict(path=str(path), sha256=sha(path.read_bytes()))
                            for name, path in tool_paths.items()}
        assert qualification == dict(subviews=subviews.validate_compiler(compiler.parent),
                                     views=views.validate_compiler(views_compiler.parent))
        report.update(status='PASS', preflight_source_unchanged=True, owner_body_unchanged=True,
                      immutable_native_link_inputs=True, all_inputs_reread=True)
    except BaseException as error:
        report['error'] = repr(error); raise
    finally:
        save()
    return report
